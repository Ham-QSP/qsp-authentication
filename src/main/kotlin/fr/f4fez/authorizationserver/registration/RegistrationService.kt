/*
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License,
or (at your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>
 */
package fr.f4fez.authorizationserver.registration

import fr.f4fez.authorizationserver.user.Emails
import fr.f4fez.authorizationserver.user.PasswordPolicy
import fr.f4fez.authorizationserver.user.UserRepository
import fr.f4fez.authorizationserver.user.UserService
import fr.f4fez.authorizationserver.user.Usernames
import org.slf4j.LoggerFactory
import org.springframework.dao.DuplicateKeyException
import org.springframework.http.HttpStatus
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.server.ResponseStatusException
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.LocalDateTime

sealed interface VerifyResult {
    data class Created(
        val callsign: String,
        /** False when signaling could not create the station: the account is valid but the user must be told. */
        val stationProvisioned: Boolean,
    ) : VerifyResult

    /** Wrong code, unknown, expired or cancelled registration: deliberately not told apart. */
    data object Invalid : VerifyResult
}

/**
 * Self-registration: a request is kept in its own table until its email is validated with a code.
 * Rate-limited and unknown-registration cases return silently so the pages answer the same way every time.
 */
@Service
class RegistrationService(
    private val registrations: RegistrationRepository,
    private val userRepository: UserRepository,
    private val userService: UserService,
    private val passwordEncoder: PasswordEncoder,
    private val passwordPolicy: PasswordPolicy,
    private val mailer: RegistrationMailer,
    private val stationProvisioner: StationProvisioner,
    private val properties: RegistrationProperties,
    private val invitationChecker: InvitationChecker,
    private val clock: Clock,
) {
    private companion object {
        const val MAX_EMAIL_LENGTH = 320

        // A bare address only: no display name, comment or list, which mail libraries would still deliver
        val BARE_EMAIL =
            Regex(
                "[A-Za-z0-9.!#\\$%&'*+/=?^_{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+",
            )
    }

    /**
     * Defense in depth: the web layer already refuses /signup when registration is closed without invitation.
     * Open registration ignores any invitation. Closed registration needs a valid one.
     * @return the callsign the invitation imposes, null when none
     */
    private fun requireOpen(invitation: String?): String? {
        if (properties.enabled) {
            return null
        }
        val check = if (invitation.isNullOrBlank()) InvitationCheck.Invalid else invitationChecker.check(invitation)
        return (check as? InvitationCheck.Valid ?: throw RegistrationClosedException()).callsign
    }

    private val logger = LoggerFactory.getLogger(RegistrationService::class.java)
    private val random = SecureRandom()

    @Transactional
    fun request(
        callsign: String,
        email: String,
        password: String,
        invitation: String? = null,
    ) {
        val imposedCallsign = requireOpen(invitation)
        val normalizedCallsign = Usernames.normalize(callsign)
        if (imposedCallsign != null && normalizedCallsign != Usernames.normalize(imposedCallsign)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "This invitation is for another callsign")
        }
        val normalizedEmail = Emails.normalize(email)
        if (!Callsigns.isValid(normalizedCallsign)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "This is not a valid callsign")
        }
        if (!BARE_EMAIL.matches(normalizedEmail) || normalizedEmail.length > MAX_EMAIL_LENGTH) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "This is not a valid email address")
        }
        if (userRepository.existsByNormalizedUsername(normalizedCallsign)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "This callsign already has an account")
        }
        passwordPolicy.requireValid(normalizedCallsign, password)

        val now = now()
        if (userRepository.existsByNormalizedEmail(normalizedEmail)) {
            if (withinHourlyLimit(normalizedCallsign, normalizedEmail, now)) {
                // Same effects and work as a normal request, so that nothing tells the two cases apart
                registrations.deleteByCallsignOrEmail(normalizedCallsign, normalizedEmail)
                passwordEncoder.encode(password)
                passwordEncoder.encode(newCode())
                mailer.sendAddressInUse(normalizedEmail)
                registrations.recordSend(normalizedEmail, normalizedCallsign, now)
            }
            return
        }
        if (!withinHourlyLimit(normalizedCallsign, normalizedEmail, now)) {
            return
        }

        registrations.deleteByCallsignOrEmail(normalizedCallsign, normalizedEmail)
        val code = newCode()
        registrations.save(
            Registration(
                callsign = normalizedCallsign,
                email = normalizedEmail,
                passwordHash = passwordEncoder.encode(password)!!,
                codeHash = passwordEncoder.encode(code)!!,
                codeExpiresAt = now.plus(properties.codeTtl),
                lastSentAt = now,
                createdAt = now,
            ),
        )
        sendCode(normalizedEmail, normalizedCallsign, code, now)
    }

    @Transactional
    fun resend(
        callsign: String,
        invitation: String? = null,
    ) {
        requireOpen(invitation)
        val normalizedCallsign = Usernames.normalize(callsign)
        val registration = registrations.findByNormalizedCallsign(normalizedCallsign) ?: return
        val now = now()
        if (registration.lastSentAt.plus(properties.resendInterval).isAfter(now) ||
            !withinHourlyLimit(registration.callsign, registration.email, now)
        ) {
            logger.info("Resend for {} skipped: throttled", registration.callsign)
            return
        }

        val code = newCode()
        registrations.save(
            registration.copy(
                codeHash = passwordEncoder.encode(code)!!,
                codeExpiresAt = now.plus(properties.codeTtl),
                failedAttempts = 0,
                lastSentAt = now,
            ),
        )
        sendCode(registration.email, registration.callsign, code, now)
    }

    /**
     * Not transactional as a whole: a wrong attempt must stay counted, and a unique-index violation on the
     * user (a concurrent validation) must not leave an aborted transaction behind.
     */
    fun verify(
        callsign: String,
        code: String,
        invitation: String? = null,
    ): VerifyResult {
        val imposedCallsign =
            try {
                requireOpen(invitation)
            } catch (e: RegistrationClosedException) {
                // An invitation that stopped being valid since the request is a refused validation, like a bad code
                if (invitation.isNullOrBlank()) throw e
                return VerifyResult.Invalid
            }
        if (imposedCallsign != null && Usernames.normalize(callsign) != Usernames.normalize(imposedCallsign)) {
            return VerifyResult.Invalid
        }
        val registration =
            registrations.findByNormalizedCallsign(Usernames.normalize(callsign)) ?: return VerifyResult.Invalid
        if (registration.codeExpiresAt.isBefore(now())) {
            return VerifyResult.Invalid
        }
        val id = registration.id!!
        if (!registrations.reserveAttempt(id, properties.maxAttempts)) {
            return VerifyResult.Invalid
        }
        if (!passwordEncoder.matches(code.trim(), registration.codeHash)) {
            registrations.deleteIfAttemptsUsedUp(id, properties.maxAttempts)
            return VerifyResult.Invalid
        }

        if (userRepository.existsByNormalizedUsername(registration.callsign) ||
            userRepository.existsByNormalizedEmail(registration.email)
        ) {
            return abandon(registration, "callsign or email taken since the request")
        }
        try {
            userService.createValidated(registration.callsign, registration.email, registration.passwordHash)
        } catch (e: DuplicateKeyException) {
            return abandon(registration, "callsign or email taken by a concurrent validation")
        }
        registrations.delete(registration)
        val provisioned = stationProvisioner.provision(registration.callsign)
        return VerifyResult.Created(registration.callsign, provisioned)
    }

    private fun abandon(
        registration: Registration,
        reason: String,
    ): VerifyResult {
        logger.info("Registration of {} dropped: {}", registration.callsign, reason)
        registrations.delete(registration)
        return VerifyResult.Invalid
    }

    @Transactional
    fun purgeExpired() {
        val threshold = now().minus(properties.retention)
        registrations.deleteCreatedBefore(threshold)
        registrations.deleteSendsBefore(threshold)
    }

    private fun sendCode(
        email: String,
        callsign: String,
        code: String,
        now: LocalDateTime,
    ) {
        mailer.sendCode(email, callsign, code, properties.codeTtl.toMinutes())
        registrations.recordSend(email, callsign, now)
    }

    private fun withinHourlyLimit(
        callsign: String,
        email: String,
        now: LocalDateTime,
    ): Boolean {
        val since = now.minus(Duration.ofHours(1))
        return registrations.countSendsByEmailSince(email, since) < properties.maxSendsPerHour &&
            registrations.countSendsByCallsignSince(callsign, since) < properties.maxSendsPerHour
    }

    private fun newCode(): String = "%06d".format(random.nextInt(1_000_000))

    private fun now(): LocalDateTime = LocalDateTime.now(clock)
}
