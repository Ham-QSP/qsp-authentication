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
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent

/** Holds consents in memory, indexed by client and normalized username so that they can be dropped by user. */
class InMemoryConsentService : RevocableConsentService {
    private val consents = HashMap<Pair<String, String>, OAuth2AuthorizationConsent>()

    @Synchronized
    override fun save(authorizationConsent: OAuth2AuthorizationConsent) {
        consents[key(authorizationConsent.registeredClientId, authorizationConsent.principalName)] =
            authorizationConsent
    }

    @Synchronized
    override fun remove(authorizationConsent: OAuth2AuthorizationConsent) {
        consents.remove(key(authorizationConsent.registeredClientId, authorizationConsent.principalName))
    }

    @Synchronized
    override fun findById(
        registeredClientId: String,
        principalName: String,
    ): OAuth2AuthorizationConsent? = consents[key(registeredClientId, principalName)]

    @Synchronized
    override fun removeAllFor(principalName: String) {
        val user = Usernames.normalize(principalName)
        consents.keys.removeIf { it.second == user }
    }

    private fun key(
        registeredClientId: String,
        principalName: String,
    ) = registeredClientId to Usernames.normalize(principalName)
}
