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

import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import java.time.Instant

/** What the authorization services look an authorization up by, and when it stops being valid. */
internal object AuthorizationTokens {
    private const val ID_TOKEN = "id_token"

    fun tokens(authorization: OAuth2Authorization): List<OAuth2Authorization.Token<*>> =
        listOfNotNull(
            authorization.getToken(OAuth2AuthorizationCode::class.java),
            authorization.accessToken,
            authorization.refreshToken,
            authorization.getToken(OidcIdToken::class.java),
        )

    /** Every value the authorization can be found by: its token values and its state. */
    fun lookupValues(authorization: OAuth2Authorization): List<String> =
        tokens(authorization).map { it.token.tokenValue } +
            listOfNotNull(authorization.getAttribute<String>(OAuth2ParameterNames.STATE))

    fun matches(
        authorization: OAuth2Authorization,
        value: String,
        type: OAuth2TokenType,
    ): Boolean =
        when (type.value) {
            OAuth2ParameterNames.STATE -> {
                authorization.getAttribute<String>(OAuth2ParameterNames.STATE) == value
            }

            OAuth2ParameterNames.CODE -> {
                authorization.getToken(OAuth2AuthorizationCode::class.java)?.token?.tokenValue == value
            }

            OAuth2ParameterNames.ACCESS_TOKEN -> {
                authorization.accessToken?.token?.tokenValue == value
            }

            OAuth2ParameterNames.REFRESH_TOKEN -> {
                authorization.refreshToken?.token?.tokenValue == value
            }

            ID_TOKEN -> {
                authorization.getToken(OidcIdToken::class.java)?.token?.tokenValue == value
            }

            else -> {
                false
            }
        }

    /**
     * When the authorization stops being valid: when its last token expires, or [PendingAuthorization.TTL] after
     * [savedAt] when it holds no token. Null when a token never expires.
     */
    fun expiresAt(
        authorization: OAuth2Authorization,
        savedAt: Instant,
    ): Instant? {
        val expirations = tokens(authorization).map { it.token.expiresAt }
        if (expirations.isEmpty()) return savedAt.plus(PendingAuthorization.TTL)
        if (expirations.any { it == null }) return null
        return expirations.filterNotNull().max()
    }

    fun isExpired(
        authorization: OAuth2Authorization,
        savedAt: Instant,
        now: Instant,
    ): Boolean = expiresAt(authorization, savedAt)?.isAfter(now) == false
}
