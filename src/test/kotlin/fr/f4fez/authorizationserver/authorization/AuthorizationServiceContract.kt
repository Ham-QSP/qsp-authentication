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

import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class MutableClock(
    private var instant: Instant = Instant.parse("2026-01-01T00:00:00Z"),
) : Clock() {
    override fun getZone() = ZoneOffset.UTC

    override fun withZone(zone: java.time.ZoneId?): Clock = this

    override fun instant(): Instant = instant

    fun advance(duration: Duration) {
        instant = instant.plus(duration)
    }
}

abstract class AuthorizationServiceContract {
    protected val clock = MutableClock()

    abstract fun service(clock: Clock): RevocableAuthorizationService

    private val client: RegisteredClient =
        RegisteredClient
            .withId("portal-id")
            .clientId("portal")
            .clientSecret("secret")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri("https://portal.example/callback")
            .build()

    fun authorization(
        principal: String,
        id: String = UUID.randomUUID().toString(),
        refreshTtl: Duration = Duration.ofHours(1),
        suffix: String = id,
    ): OAuth2Authorization {
        val now = clock.instant()
        val short = Duration.ofMinutes(5)
        return OAuth2Authorization
            .withRegisteredClient(client)
            .id(id)
            .principalName(principal)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .attribute(OAuth2ParameterNames.STATE, "state-$suffix")
            .token(OAuth2AuthorizationCode("code-$suffix", now, now.plus(short)))
            .accessToken(OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-$suffix", now, now.plus(short)))
            .refreshToken(OAuth2RefreshToken("refresh-$suffix", now, now.plus(refreshTtl)))
            .token(
                OidcIdToken(
                    "id-$suffix",
                    now,
                    now.plus(short),
                    mapOf("sub" to principal, "iss" to "https://auth.example"),
                ),
            ).build()
    }

    @Test
    fun `save then findById returns an equal authorization`() {
        val service = service(clock)
        val authorization = authorization("F4VFA", "a1")
        service.save(authorization)
        assertEquals(authorization, service.findById("a1"))
    }

    @Test
    fun `findByToken finds it by every token kind, with and without the token type`() {
        val service = service(clock)
        val authorization = authorization("F4VFA", "a1", suffix = "x")
        service.save(authorization)
        val lookups =
            listOf(
                "code-x" to OAuth2ParameterNames.CODE,
                "access-x" to OAuth2ParameterNames.ACCESS_TOKEN,
                "refresh-x" to OAuth2ParameterNames.REFRESH_TOKEN,
                "id-x" to ID_TOKEN,
                "state-x" to OAuth2ParameterNames.STATE,
            )
        lookups.forEach { (value, type) ->
            assertEquals(authorization, service.findByToken(value, null), "untyped $value")
            assertEquals(authorization, service.findByToken(value, OAuth2TokenType(type)), "typed $value")
        }
        assertNull(service.findByToken("unknown", null))
        assertNull(service.findByToken("access-x", OAuth2TokenType(OAuth2ParameterNames.REFRESH_TOKEN)))
    }

    @Test
    fun `remove makes every lookup return null`() {
        val service = service(clock)
        val authorization = authorization("F4VFA", "a1", suffix = "x")
        service.save(authorization)
        service.remove(authorization)
        assertNull(service.findById("a1"))
        listOf("code-x", "access-x", "refresh-x", "id-x", "state-x").forEach {
            assertNull(service.findByToken(it, null), it)
        }
    }

    @Test
    fun `saving an updated authorization makes the old refresh token unfindable and the new one findable`() {
        val service = service(clock)
        val original = authorization("F4VFA", "a1", suffix = "old")
        service.save(original)
        val now = clock.instant()
        val rotated =
            OAuth2Authorization
                .from(original)
                .refreshToken(OAuth2RefreshToken("refresh-new", now, now.plus(Duration.ofHours(1))))
                .build()
        service.save(rotated)
        val refresh = OAuth2TokenType.REFRESH_TOKEN
        assertNull(service.findByToken("refresh-old", refresh))
        assertNull(service.findByToken("refresh-old", null))
        assertEquals(rotated, service.findByToken("refresh-new", refresh))
        assertEquals(rotated, service.findById("a1"))
    }

    @Test
    fun `an authorization whose tokens are all expired is not returned`() {
        val service = service(clock)
        service.save(authorization("F4VFA", "a1", refreshTtl = Duration.ofHours(1), suffix = "x"))
        clock.advance(Duration.ofMinutes(30))
        assertNotNull(service.findById("a1"))
        assertNotNull(service.findByToken("refresh-x", null))
        clock.advance(Duration.ofHours(1))
        assertNull(service.findById("a1"))
        assertNull(service.findByToken("refresh-x", null))
        assertNull(service.findByToken("access-x", null))
    }

    @Test
    fun `revokeAllFor removes every authorization of the user whatever the case of the name, and leaves other users`() {
        val service = service(clock)
        service.save(authorization("F4VFA", "a1"))
        service.save(authorization("f4vfa", "a2"))
        service.save(authorization("W1AW", "a3"))
        service.revokeAllFor("f4vfa")
        assertNull(service.findById("a1"))
        assertNull(service.findById("a2"))
        assertNotNull(service.findById("a3"))
    }

    @Test
    fun `revokeAllFor on an unknown user does nothing`() {
        val service = service(clock)
        service.save(authorization("F4VFA", "a1"))
        service.revokeAllFor("nobody")
        assertNotNull(service.findById("a1"))
    }

    @Test
    fun `a state-only authorization is findable before the pending ttl and gone after it`() {
        val service = service(clock)
        val pending =
            OAuth2Authorization
                .withRegisteredClient(client)
                .id("p1")
                .principalName("F4VFA")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(OAuth2ParameterNames.STATE, "pending-state")
                .build()
        service.save(pending)
        clock.advance(PendingAuthorization.TTL.minusSeconds(1))
        assertNotNull(service.findById("p1"))
        assertNotNull(service.findByToken("pending-state", null))
        clock.advance(Duration.ofSeconds(2))
        assertNull(service.findByToken("pending-state", null))
        assertNull(service.findById("p1"))
    }

    private companion object {
        const val ID_TOKEN = "id_token"
    }
}
