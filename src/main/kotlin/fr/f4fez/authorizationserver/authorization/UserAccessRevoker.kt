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
package fr.f4fez.authorizationserver.authorization

import org.slf4j.LoggerFactory
import org.springframework.dao.DataAccessException
import org.springframework.stereotype.Component

/**
 * Cuts the access a user holds through the OAuth2 and login state: authorizations (refresh tokens) and HTTP sessions,
 * and optionally the consents.
 *
 * Each step runs on its own and a failure is only logged: the user change that triggered the revocation is already
 * committed and must not fail because of the state store, and one failing step must not skip the others. The
 * `CurrentUserTokenCustomizer` still refuses the next refresh of a user who is no longer allowed.
 */
@Component
class UserAccessRevoker(
    private val authorizations: RevocableAuthorizationService,
    private val consents: RevocableConsentService,
    private val sessions: UserSessionRevoker,
) {
    /** Removes the authorizations and ends the sessions of [username]. */
    fun revoke(username: String) {
        attempt("remove the authorizations", username) { authorizations.revokeAllFor(username) }
        attempt("end the sessions", username) { sessions.endSessionsOf(username) }
    }

    /** Does what [revoke] does and also removes the consents of [username]. */
    fun revokeAndForgetConsents(username: String) {
        revoke(username)
        attempt("remove the consents", username) { consents.removeAllFor(username) }
    }

    private fun attempt(
        action: String,
        username: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: DataAccessException) {
            logger.error("Could not {} of user '{}': {}", action, username, e.javaClass.name)
        }
    }

    private companion object {
        val logger = LoggerFactory.getLogger(UserAccessRevoker::class.java)
    }
}
