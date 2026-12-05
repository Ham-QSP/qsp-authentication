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
package fr.f4fez.authorizationserver.user

import fr.f4fez.authorizationserver.authentication.LoginAttemptLimiter
import fr.f4fez.authorizationserver.authentication.ThrottledDaoAuthenticationProvider
import fr.f4fez.authorizationserver.authorization.UserAccessRevoker
import org.springframework.http.HttpStatus
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.support.TransactionSynchronization
import org.springframework.transaction.support.TransactionSynchronizationManager
import org.springframework.web.server.ResponseStatusException
import java.time.LocalDateTime
import java.util.UUID

@Service
class UserService(
    private val userRepository: UserRepository,
    private val passwordEncoder: PasswordEncoder,
    private val authorityRepository: AuthorityRepository,
    private val passwordPolicy: PasswordPolicy,
    private val loginAttemptLimiter: LoginAttemptLimiter,
    private val accessRevoker: UserAccessRevoker,
) {
    companion object {
        private const val DEFAULT_AUTHORITY = "ROLE_USER"
    }

    fun findAll(): List<User> = userRepository.findAll().toList()

    fun findById(id: UUID): User =
        userRepository
            .findById(id)
            .orElseThrow { ResponseStatusException(HttpStatus.NOT_FOUND, "User '$id' not found") }

    fun findByEmail(email: String): List<User> = userRepository.findAllByNormalizedEmail(Emails.normalize(email))

    fun findByUsernameOrNull(username: String): User? =
        userRepository.findByNormalizedUsername(Usernames.normalize(username))

    fun findByUsername(username: String): User =
        findByUsernameOrNull(username)
            ?: throw ResponseStatusException(HttpStatus.NOT_FOUND, "User '$username' not found")

    @Transactional
    fun create(request: CreateUserRequest): User {
        val username = Usernames.normalize(request.username)
        val email = Emails.normalize(request.email)
        if (!Usernames.isValid(username)) {
            throw ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Username may only contain letters A-Z, digits and '_'",
            )
        }
        if (userRepository.existsByNormalizedUsername(username)) {
            throw ResponseStatusException(HttpStatus.CONFLICT, "Username '$username' is already taken")
        }
        if (userRepository.existsByNormalizedEmail(email)) {
            throw ResponseStatusException(HttpStatus.CONFLICT, "Email '$email' is already used")
        }

        passwordPolicy.requireValid(username, request.password)

        val user =
            User(
                username = username,
                password = passwordEncoder.encode(request.password)!!,
                enabled = request.enabled,
                email = email,
                emailValidated = false,
                authorities = setOf(UserAuthority(DEFAULT_AUTHORITY)),
            )
        return userRepository.save(user)
    }

    /**
     * Creates the account of a validated self-registration. Identifiers must already be normalized and the password
     * already encoded.
     */
    fun createValidated(
        username: String,
        email: String,
        encodedPassword: String,
    ): User =
        userRepository.save(
            User(
                username = username,
                password = encodedPassword,
                enabled = true,
                email = email,
                emailValidated = true,
                authorities = setOf(UserAuthority(DEFAULT_AUTHORITY)),
            ),
        )

    @Transactional
    fun update(
        id: UUID,
        request: UpdateUserRequest,
    ): User {
        val existing = findById(id)
        val email = Emails.normalize(request.email)
        if (Emails.normalize(existing.email) != email && userRepository.existsByNormalizedEmail(email)) {
            throw ResponseStatusException(HttpStatus.CONFLICT, "Email '$email' is already used")
        }

        request.roles?.let(::requireKnownRoles)
        request.password?.let { passwordPolicy.requireValid(existing.username, it) }

        val updated =
            existing.copy(
                email = email,
                enabled = request.enabled,
                emailValidated = request.emailValidated ?: existing.emailValidated,
                passwordExpiration =
                    when {
                        request.passwordExpiration != null -> request.passwordExpiration.orElse(null)

                        // A password chosen by an admin must be replaced by the user at the next login
                        request.password != null -> LocalDateTime.now()

                        else -> existing.passwordExpiration
                    },
                password = request.password?.let { passwordEncoder.encode(it)!! } ?: existing.password,
                passwordChangedAt = if (request.password != null) LocalDateTime.now() else existing.passwordChangedAt,
                authorities = request.roles?.mapTo(mutableSetOf(), ::UserAuthority) ?: existing.authorities,
            )
        val saved = userRepository.save(updated)
        if ((existing.enabled && !request.enabled) || request.password != null) {
            afterCommit { accessRevoker.revoke(saved.username) }
        }
        return saved
    }

    fun changePassword(
        username: String,
        request: ChangePasswordRequest,
    ) {
        val user = findByUsername(username)
        // Same key as the login throttling, so case variants share one failure count
        val throttlingKey = Usernames.normalize(username)
        if (loginAttemptLimiter.isLocked(throttlingKey)) {
            throw ResponseStatusException(
                HttpStatus.TOO_MANY_REQUESTS,
                ThrottledDaoAuthenticationProvider.LOCKED_MESSAGE,
            )
        }
        if (!passwordEncoder.matches(request.currentPassword, user.password)) {
            loginAttemptLimiter.recordFailure(throttlingKey)
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Current password is incorrect")
        }
        loginAttemptLimiter.recordSuccess(throttlingKey)
        passwordPolicy.requireValid(user.username, request.newPassword)
        storePassword(user, request.newPassword)
    }

    /** Replaces the password of [username] without asking for the current one: the caller has proved who they are. */
    fun resetPassword(
        username: String,
        newPassword: String,
    ) = storePassword(findByUsername(username), newPassword)

    fun renewExpiredPassword(
        username: String,
        newPassword: String,
    ) {
        val user = findByUsername(username)
        if (passwordEncoder.matches(newPassword, user.password)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "The new password must differ from the expired one")
        }
        passwordPolicy.requireValid(user.username, newPassword)
        storePassword(user, newPassword)
    }

    fun delete(id: UUID) {
        val user = findById(id)
        userRepository.deleteById(id)
        afterCommit { accessRevoker.revokeAndForgetConsents(user.username) }
    }

    private fun storePassword(
        user: User,
        newPassword: String,
    ) {
        userRepository.save(
            user.copy(
                password = passwordEncoder.encode(newPassword)!!,
                passwordExpiration = null,
                passwordChangedAt = LocalDateTime.now(),
            ),
        )
        afterCommit { accessRevoker.revoke(user.username) }
    }

    /**
     * Runs [action] once the surrounding transaction has committed, or at once when there is none. A transaction that
     * rolls back runs nothing: the change did not happen.
     */
    private fun afterCommit(action: () -> Unit) {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            TransactionSynchronizationManager.registerSynchronization(
                object : TransactionSynchronization {
                    override fun afterCommit() = action()
                },
            )
        } else {
            action()
        }
    }

    private fun requireKnownRoles(roles: Set<String>) {
        val unknown = roles - authorityRepository.findAllById(roles).mapTo(mutableSetOf()) { it.authority }
        if (unknown.isNotEmpty()) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown roles: ${unknown.sorted().joinToString()}")
        }
    }
}
