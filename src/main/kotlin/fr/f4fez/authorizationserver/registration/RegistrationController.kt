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

import fr.f4fez.authorizationserver.user.Usernames
import io.swagger.v3.oas.annotations.Hidden
import jakarta.servlet.http.HttpServletRequest
import org.springframework.context.MessageSource
import org.springframework.context.i18n.LocaleContextHolder
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.server.ResponseStatusException
import org.springframework.web.servlet.ModelAndView

/**
 * Self-registration pages, opened by anonymous visitors in the authentication popup.
 */
@Hidden
@Controller
@RequestMapping("/signup")
class RegistrationController(
    private val registrationService: RegistrationService,
    private val invitationChecker: InvitationChecker,
    private val properties: RegistrationProperties,
    private val messageSource: MessageSource,
) {
    /**
     * With an invitation and registration closed, the invitation is checked here to show the form or the
     * refusal; the callsign it imposes is prefilled and read-only. Open registration ignores invitations.
     */
    @GetMapping
    fun form(
        @RequestParam(required = false) invitation: String?,
    ): ModelAndView {
        if (invitation.isNullOrBlank() || properties.enabled) {
            return ModelAndView("signup")
        }
        val check = invitationChecker.check(invitation)
        if (check !is InvitationCheck.Valid) {
            throw RegistrationClosedException()
        }
        return ModelAndView("signup")
            .addObject("invitation", invitation)
            .addObject("callsign", check.callsign)
            .addObject("callsignLocked", check.callsign != null)
    }

    @PostMapping
    fun register(
        @RequestParam(defaultValue = "") callsign: String,
        @RequestParam(defaultValue = "") email: String,
        @RequestParam(defaultValue = "") password: String,
        @RequestParam(defaultValue = "") confirmPassword: String,
        @RequestParam(required = false) invitation: String?,
    ): ModelAndView {
        if (password != confirmPassword) {
            return formWithError(callsign, email, message("signup.error.mismatch"), invitation)
        }
        try {
            registrationService.request(callsign, email, password, invitation)
        } catch (e: RegistrationClosedException) {
            throw e
        } catch (e: ResponseStatusException) {
            return formWithError(callsign, email, e.reason, invitation)
        }
        return ModelAndView("redirect:/signup/verify")
            .addObject("callsign", Usernames.normalize(callsign))
            .apply { carriedInvitation(invitation)?.let { addObject("invitation", it) } }
    }

    @GetMapping("/verify")
    fun verifyForm(
        @RequestParam(defaultValue = "") callsign: String,
        @RequestParam(required = false) invitation: String?,
    ): ModelAndView = verifyPage(callsign, invitation)

    @PostMapping("/verify")
    fun verify(
        @RequestParam(defaultValue = "") callsign: String,
        @RequestParam(defaultValue = "") code: String,
        @RequestParam(required = false) invitation: String?,
    ): ModelAndView =
        when (val result = registrationService.verify(callsign, code, invitation)) {
            is VerifyResult.Created -> {
                ModelAndView("signup-done")
                    .addObject("callsign", result.callsign)
                    .addObject("stationProvisioned", result.stationProvisioned)
            }

            VerifyResult.Invalid -> {
                verifyPage(callsign, invitation, HttpStatus.BAD_REQUEST)
                    .addObject("error", message("signup.verify.invalid"))
            }
        }

    @PostMapping("/resend")
    fun resend(
        @RequestParam(defaultValue = "") callsign: String,
        @RequestParam(required = false) invitation: String?,
    ): ModelAndView {
        registrationService.resend(callsign, invitation)
        // Same answer whether or not a registration is pending
        return verifyPage(callsign, invitation)
            .addObject("info", message("signup.verify.resent"))
    }

    /**
     * Raised by RegistrationGate for any /signup request while registration is closed, and by the service when
     * the invitation that was supplied is not usable: the page then says so.
     */
    @ExceptionHandler(RegistrationClosedException::class)
    fun closed(request: HttpServletRequest): ModelAndView =
        ModelAndView("signup-closed", HttpStatus.FORBIDDEN)
            .addObject("invitationRefused", !request.getParameter("invitation").isNullOrEmpty())

    /** The invitation only matters, and is only carried between pages, while registration is closed. */
    private fun carriedInvitation(invitation: String?): String? =
        invitation?.takeIf { it.isNotEmpty() && !properties.enabled }

    private fun verifyPage(
        callsign: String,
        invitation: String?,
        status: HttpStatus = HttpStatus.OK,
    ): ModelAndView =
        ModelAndView("signup-verify", status)
            .addObject("callsign", callsign)
            .addObject("invitation", carriedInvitation(invitation))

    private fun formWithError(
        callsign: String,
        email: String,
        error: String?,
        invitation: String?,
    ): ModelAndView {
        val carried = carriedInvitation(invitation)
        // The form shows the callsign the invitation imposes, not the one that was typed
        val imposed = carried?.let { (invitationChecker.check(it) as? InvitationCheck.Valid)?.callsign }
        return ModelAndView("signup", HttpStatus.BAD_REQUEST)
            .addObject("callsign", imposed ?: callsign)
            .addObject("callsignLocked", imposed != null)
            .addObject("email", email)
            .addObject("invitation", carried)
            .addObject("error", error)
    }

    private fun message(code: String): String = messageSource.getMessage(code, null, LocaleContextHolder.getLocale())
}
