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

import fr.f4fez.authorizationserver.user.Usernames
import org.springframework.session.FindByIndexNameSessionRepository
import org.springframework.session.IndexResolver
import org.springframework.session.PrincipalNameIndexResolver
import org.springframework.session.Session

/** Ends the HTTP (login) sessions of a user, whatever the case of the given username. */
fun interface UserSessionRevoker {
    fun endSessionsOf(username: String)

    companion object {
        /** The in-memory store: the container's sessions cannot be found by user. */
        val NONE = UserSessionRevoker { }
    }
}

/**
 * Finds the sessions of a user in the principal-name index of Spring Session and deletes them.
 *
 * The index holds normalized usernames, see [NormalizedPrincipalNameIndexResolver], so the case of the given
 * username does not matter.
 */
class ValkeyUserSessionRevoker(
    private val sessions: FindByIndexNameSessionRepository<out Session>,
) : UserSessionRevoker {
    override fun endSessionsOf(username: String) {
        sessions.findByPrincipalName(Usernames.normalize(username)).keys.forEach(sessions::deleteById)
    }
}

/**
 * Indexes each session under the normalized name of its principal.
 *
 * The authentication keeps the username as typed at login ("f4vfa" as well as "F4VFA"), while the users are stored
 * and compared in uppercase.
 */
class NormalizedPrincipalNameIndexResolver : IndexResolver<Session> {
    private val principalName = PrincipalNameIndexResolver<Session>()

    override fun resolveIndexesFor(session: Session): Map<String, String> =
        principalName
            .resolveIndexValueFor(session)
            ?.let { mapOf(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME to Usernames.normalize(it)) }
            ?: emptyMap()
}
