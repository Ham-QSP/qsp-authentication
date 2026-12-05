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

import fr.f4fez.authorizationserver.ValkeyContainerSupport
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.data.redis.connection.RedisPassword
import org.springframework.data.redis.connection.RedisStandaloneConfiguration
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.FactorGrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.userdetails.User
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.web.authentication.WebAuthenticationDetails
import java.net.URI
import java.security.MessageDigest
import java.security.Principal
import java.time.Clock
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

@ExtendWith(OutputCaptureExtension::class)
class ValkeyAuthorizationServiceTest : AuthorizationServiceContract() {
    override fun service(clock: Clock): RevocableAuthorizationService =
        ValkeyAuthorizationService(template, AuthorizationJson.mapper(), clock, PREFIX)

    @BeforeEach
    fun flush() {
        template.keys("$PREFIX*").takeIf { it.isNotEmpty() }?.let { template.delete(it) }
    }

    private fun sha256(value: String) =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))

    @Test
    fun `the stored value and keys expire with the tokens`() {
        val service = service(clock)
        service.save(authorization("F4VFA", "a1", refreshTtl = Duration.ofHours(1), suffix = "x"))
        val maximum = Duration.ofHours(1).plusSeconds(60).seconds
        val keys =
            listOf("${PREFIX}id:a1", "${PREFIX}user:F4VFA") +
                listOf("code-x", "access-x", "refresh-x", "id-x", "state-x").map { "${PREFIX}token:${sha256(it)}" }
        keys.forEach { key ->
            val ttl = template.getExpire(key, TimeUnit.SECONDS)
            assertTrue(ttl in 1..maximum, "$key expires in $ttl s")
        }
    }

    @Test
    fun `no key name contains a raw token value`() {
        service(clock).save(authorization("F4VFA", "a1", suffix = "raw-secret"))
        val keys = template.keys("$PREFIX*")
        assertEquals(7, keys.size, keys.toString())
        keys.forEach { assertFalse(it.contains("raw-secret"), it) }
    }

    @Test
    fun `saving drops from the user index the ids whose value has expired`() {
        val service = service(clock)
        service.save(authorization("F4VFA", "a1"))
        // The value expires in Valkey on its own, without going through the service
        template.delete("${PREFIX}id:a1")
        service.save(authorization("f4vfa", "a2"))
        assertEquals(setOf("a2"), template.opsForSet().members("${PREFIX}user:F4VFA"))
    }

    @Test
    fun `the user index holds the id after save and is emptied by remove`() {
        val service = service(clock)
        val authorization = authorization("f4vfa", "a1")
        service.save(authorization)
        assertEquals(setOf("a1"), template.opsForSet().members("${PREFIX}user:F4VFA"))
        service.remove(authorization)
        assertFalse(template.hasKey("${PREFIX}user:F4VFA"))
        assertEquals(emptySet(), template.keys("$PREFIX*"))
    }

    @Test
    fun `a malformed stored value is treated as absent and logged`(output: CapturedOutput) {
        template.opsForValue().set("${PREFIX}id:bad", "{not json")
        template.opsForValue().set("${PREFIX}token:${sha256("some-token")}", "bad")
        val service = service(clock)
        assertNull(service.findById("bad"))
        assertNull(service.findByToken("some-token", null))
        assertTrue(output.out.contains("bad"), output.out)
        assertTrue(output.out.contains("Unreadable authorization"), output.out)
    }

    @Test
    fun `an authorization as the authorization code flow saves it round-trips with its authentication`() {
        val now = clock.instant()
        val client =
            RegisteredClient
                .withId("6d9a3f1e-portal")
                .clientId("portal")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:3000")
                .scope("openid")
                .scope("profile")
                .build()
        val authorities =
            listOf(
                SimpleGrantedAuthority("ROLE_USER"),
                FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY).issuedAt(now).build(),
            )
        val authentication =
            UsernamePasswordAuthenticationToken
                .authenticated(User("F4VFA", "", authorities), null, authorities)
                .apply { details = WebAuthenticationDetails("127.0.0.1", "session-1") }
        val request =
            OAuth2AuthorizationRequest
                .authorizationCode()
                .authorizationUri("http://localhost/oauth2/authorize")
                .clientId("portal")
                .redirectUri("http://localhost:3000")
                .scopes(setOf("openid", "profile"))
                .state("state-1")
                .additionalParameters(
                    mapOf(
                        PkceParameterNames.CODE_CHALLENGE to "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                        PkceParameterNames.CODE_CHALLENGE_METHOD to "S256",
                    ),
                ).build()
        val accessClaims =
            mapOf(
                "sub" to "F4VFA",
                "aud" to listOf("portal"),
                "nbf" to now,
                "iat" to now,
                "exp" to now.plusSeconds(180),
                "iss" to URI("http://localhost").toURL(),
                "scope" to setOf("openid", "profile"),
                "roles" to setOf("USER"),
                "jti" to "jti-1",
            )
        val idClaims =
            mapOf("sub" to "F4VFA", "aud" to listOf("portal"), "iat" to now, "exp" to now.plusSeconds(1800))
        val authorization =
            OAuth2Authorization
                .withRegisteredClient(client)
                .id("flow-1")
                .principalName("F4VFA")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(setOf("openid", "profile"))
                .attribute(Principal::class.java.name, authentication)
                .attribute(OAuth2AuthorizationRequest::class.java.name, request)
                .token(OAuth2AuthorizationCode("code-1", now, now.plusSeconds(300))) {
                    it[OAuth2Authorization.Token.INVALIDATED_METADATA_NAME] = true
                }.token(
                    OAuth2AccessToken(
                        OAuth2AccessToken.TokenType.BEARER,
                        "access-1",
                        now,
                        now.plusSeconds(180),
                        setOf("openid", "profile"),
                    ),
                ) {
                    it[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = accessClaims
                    it[OAuth2Authorization.Token.INVALIDATED_METADATA_NAME] = false
                }.refreshToken(OAuth2RefreshToken("refresh-1", now, now.plus(Duration.ofHours(12))))
                .token(OidcIdToken("id-1", now, now.plusSeconds(1800), idClaims)) {
                    it[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = idClaims
                }.build()
        val service = service(clock)
        service.save(authorization)

        val found = service(clock).findById("flow-1")!!
        assertEquals(authorization, found)
        assertEquals(
            authentication,
            found.getAttribute<UsernamePasswordAuthenticationToken>(Principal::class.java.name),
        )
        assertEquals(found, service.findByToken("refresh-1", null))
    }

    companion object {
        private const val PREFIX = "test:authz:"

        val template: StringRedisTemplate by lazy {
            val configuration =
                RedisStandaloneConfiguration(ValkeyContainerSupport.host, ValkeyContainerSupport.port).apply {
                    password = RedisPassword.of(ValkeyContainerSupport.PASSWORD)
                }
            val factory = LettuceConnectionFactory(configuration).apply { afterPropertiesSet() }
            factory.start()
            StringRedisTemplate(factory)
        }
    }
}
