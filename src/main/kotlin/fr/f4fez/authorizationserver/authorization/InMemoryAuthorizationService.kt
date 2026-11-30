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
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import java.time.Clock
import java.time.Duration
import java.time.Instant

/** Lifetime of an authorization that holds no expiring token yet, such as one waiting for consent. */
object PendingAuthorization {
    val TTL: Duration = Duration.ofMinutes(10)
}

/**
 * Holds authorizations in memory. Unlike the stock implementation it purges expired authorizations
 * and can drop every authorization of a user.
 */
class InMemoryAuthorizationService(
    private val clock: Clock,
) : RevocableAuthorizationService {
    private val byId = HashMap<String, OAuth2Authorization>()
    private val savedAt = HashMap<String, Instant>()
    private val byToken = HashMap<String, String>()
    private val byUser = HashMap<String, MutableSet<String>>()

    @Synchronized
    override fun save(authorization: OAuth2Authorization) {
        purgeExpired()
        byId[authorization.id]?.let { unindex(it) }
        byId[authorization.id] = authorization
        savedAt[authorization.id] = clock.instant()
        tokenValues(authorization).forEach { byToken[it] = authorization.id }
        byUser.getOrPut(userKey(authorization)) { HashSet() }.add(authorization.id)
    }

    @Synchronized
    override fun remove(authorization: OAuth2Authorization) {
        byId[authorization.id]?.let { drop(it) }
    }

    @Synchronized
    override fun findById(id: String): OAuth2Authorization? = live(byId[id])

    @Synchronized
    override fun findByToken(
        token: String,
        tokenType: OAuth2TokenType?,
    ): OAuth2Authorization? {
        val authorization = byToken[token]?.let { byId[it] } ?: return null
        if (tokenType != null && !matches(authorization, token, tokenType)) return null
        return live(authorization)
    }

    @Synchronized
    override fun revokeAllFor(principalName: String) {
        byUser[Usernames.normalize(principalName)]?.toList()?.forEach { id -> byId[id]?.let { drop(it) } }
    }

    private fun live(authorization: OAuth2Authorization?): OAuth2Authorization? {
        if (authorization == null) return null
        if (isExpired(authorization, clock.instant())) {
            drop(authorization)
            return null
        }
        return authorization
    }

    private fun purgeExpired() {
        val now = clock.instant()
        byId.values.filter { isExpired(it, now) }.forEach { drop(it) }
    }

    private fun drop(authorization: OAuth2Authorization) {
        unindex(authorization)
        byId.remove(authorization.id)
        savedAt.remove(authorization.id)
    }

    private fun unindex(authorization: OAuth2Authorization) {
        tokenValues(authorization).forEach { byToken.remove(it, authorization.id) }
        val key = userKey(authorization)
        byUser[key]?.let {
            it.remove(authorization.id)
            if (it.isEmpty()) byUser.remove(key)
        }
    }

    private fun userKey(authorization: OAuth2Authorization) = Usernames.normalize(authorization.principalName)

    private fun tokens(authorization: OAuth2Authorization): List<OAuth2Authorization.Token<*>> =
        listOfNotNull(
            authorization.getToken(OAuth2AuthorizationCode::class.java),
            authorization.accessToken,
            authorization.refreshToken,
            authorization.getToken(OidcIdToken::class.java),
        )

    private fun tokenValues(authorization: OAuth2Authorization): List<String> =
        tokens(authorization).map { it.token.tokenValue } +
            listOfNotNull(authorization.getAttribute<String>(OAuth2ParameterNames.STATE))

    private fun matches(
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

    private fun isExpired(
        authorization: OAuth2Authorization,
        now: Instant,
    ): Boolean {
        val expirations = tokens(authorization).map { it.token.expiresAt }
        if (expirations.isEmpty()) {
            val saved = savedAt[authorization.id] ?: return false
            return !saved.plus(PendingAuthorization.TTL).isAfter(now)
        }
        return expirations.all { it != null && !it.isAfter(now) }
    }

    private companion object {
        const val ID_TOKEN = "id_token"
    }
}
