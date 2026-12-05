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

import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService

/** An authorization service able to drop every authorization held for a user. */
interface RevocableAuthorizationService : OAuth2AuthorizationService {
    /** Removes all authorizations of [principalName], compared case-insensitively as usernames are. */
    fun revokeAllFor(principalName: String)
}
