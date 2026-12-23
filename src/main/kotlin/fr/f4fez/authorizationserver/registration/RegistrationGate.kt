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

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.web.servlet.HandlerInterceptor

/**
 * Stops every request to /signup when self-registration is turned off, before the controller runs: the
 * controller then shows the message. One place for all the pages and submissions, present and future.
 * Requests with an invitation parameter go through: the invitation is checked by the service.
 */
class RegistrationGate(
    private val properties: RegistrationProperties,
) : HandlerInterceptor {
    override fun preHandle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        handler: Any,
    ): Boolean {
        // A request that carries an invitation is judged by the service, which checks the code
        if (!properties.enabled && request.getParameter("invitation").isNullOrEmpty()) {
            throw RegistrationClosedException()
        }
        return true
    }
}
