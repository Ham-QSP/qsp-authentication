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

import com.jayway.jsonpath.JsonPath
import com.nimbusds.jwt.SignedJWT
import fr.f4fez.authorizationserver.AuthenticationApplication
import fr.f4fez.authorizationserver.ValkeyContainerSupport
import fr.f4fez.authorizationserver.user.CreateUserRequest
import fr.f4fez.authorizationserver.user.UserRepository
import fr.f4fez.authorizationserver.user.UserService
import fr.f4fez.authorizationserver.user.Usernames
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.http.MediaType
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.web.FilterChainProxy
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.util.HtmlUtils
import org.springframework.web.util.UriComponentsBuilder
import org.testcontainers.containers.PostgreSQLContainer
import java.net.URI
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** The authorization code flow on one application context, then the refresh on a new one, with the Valkey store. */
class AuthorizationRestartTest {
    private fun start(): ConfigurableApplicationContext {
        val properties =
            ValkeyContainerSupport.properties() +
                mapOf(
                    "server.port" to "0",
                    "spring.datasource.url" to postgres.jdbcUrl,
                    "spring.datasource.username" to postgres.username,
                    "spring.datasource.password" to postgres.password,
                    "qsp.authorization.signing-keys" to keyLocations.joinToString(","),
                )
        val args = properties.map { (name, value) -> "--$name=$value" }
        return SpringApplicationBuilder(AuthenticationApplication::class.java).run(*args.toTypedArray())
    }

    private fun mockMvc(context: ConfigurableApplicationContext): MockMvc =
        MockMvcBuilders
            .webAppContextSetup(context as WebApplicationContext)
            .addFilters<DefaultMockMvcBuilder>(context.getBean(FilterChainProxy::class.java))
            .build()

    private fun hiddenFields(form: String): List<Pair<String, String>> =
        Regex("""<input[^>]*type="hidden"[^>]*>""")
            .findAll(form)
            .map { input ->
                fun attribute(name: String) =
                    Regex("""\s$name="([^"]*)"""")
                        .find(input.value)
                        ?.groupValues
                        ?.get(1)
                        ?.let(HtmlUtils::htmlUnescape)
                attribute("name")!! to (attribute("value") ?: "")
            }.toList()

    private fun csrfToken(html: String): String =
        assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html), html).groupValues[1]

    private fun login(
        mockMvc: MockMvc,
        username: String,
    ): MockHttpSession {
        val session = MockHttpSession()
        val page =
            mockMvc
                .perform(get("/login").session(session))
                .andReturn()
                .response.contentAsString
        mockMvc
            .perform(
                post("/login")
                    .session(session)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("username", username)
                    .param("password", "secret")
                    .param("_csrf", csrfToken(page)),
            ).andExpect(redirectedUrl("/"))
        return session
    }

    /** Authorization request with PKCE, then consent; returns the authorization code. */
    private fun authorizationCode(
        mockMvc: MockMvc,
        session: MockHttpSession,
    ): String {
        val consentUrl =
            mockMvc
                .perform(
                    get("/oauth2/authorize")
                        .session(session)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "portal")
                        .queryParam("scope", "openid profile")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("state", "restart_state")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"),
                ).andReturn()
                .response.redirectedUrl!!
        assertTrue(consentUrl.contains("/oauth2/consent"), consentUrl)
        val html =
            mockMvc
                .perform(get(URI.create(consentUrl)).session(session))
                .andExpect(status().isOk)
                .andReturn()
                .response.contentAsString
        val accept = assertNotNull(Regex("""<form[^>]*>.*?</form>""", RegexOption.DOT_MATCHES_ALL).find(html)).value
        val request =
            post("/oauth2/authorize")
                .session(session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        hiddenFields(accept).forEach { (name, value) -> request.param(name, value) }
        val redirect =
            mockMvc
                .perform(request)
                .andReturn()
                .response.redirectedUrl!!
        assertTrue(redirect.startsWith(REDIRECT_URI), redirect)
        val code =
            UriComponentsBuilder
                .fromUriString(redirect)
                .build()
                .queryParams
                .getFirst("code")
        return assertNotNull(code, redirect)
    }

    private fun tokenRequest(
        mockMvc: MockMvc,
        vararg parameters: Pair<String, String>,
    ) = mockMvc
        .perform(
            post("/oauth2/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", "portal")
                .apply { parameters.forEach { (name, value) -> param(name, value) } },
        ).andReturn()
        .response

    /** Credentials are erased before an authorization is stored: no stored value holds the password hash. */
    private fun assertNoPasswordHashStored(
        context: ConfigurableApplicationContext,
        username: String,
    ) {
        val hash =
            context
                .getBean(
                    UserRepository::class.java,
                ).findByNormalizedUsername(Usernames.normalize(username))!!
                .password
        val template = context.getBean(StringRedisTemplate::class.java)
        val keys = template.keys("qsp:authz:id:*")
        assertTrue(keys.isNotEmpty())
        keys.mapNotNull { template.opsForValue().get(it) }.forEach { stored ->
            assertFalse(stored.contains("{bcrypt}"), stored)
            assertFalse(stored.contains(hash.removePrefix("{bcrypt}").take(20)), stored)
        }
    }

    private fun kid(accessToken: String): String = SignedJWT.parse(accessToken).header.keyID

    @Test
    fun `a refresh token obtained before a restart still gives an access token after it`() {
        val first = start()
        val (refreshToken, kid) =
            first.use { context ->
                context
                    .getBean(UserService::class.java)
                    .create(CreateUserRequest(username = "restart_user", password = "secret", email = "r@localhost"))
                val mockMvc = mockMvc(context)
                val code = authorizationCode(mockMvc, login(mockMvc, "restart_user"))
                val response =
                    tokenRequest(
                        mockMvc,
                        "grant_type" to "authorization_code",
                        "code" to code,
                        "redirect_uri" to REDIRECT_URI,
                        "code_verifier" to CODE_VERIFIER,
                    )
                assertEquals(200, response.status, response.contentAsString)
                assertNoPasswordHashStored(context, "restart_user")
                val body = response.contentAsString
                JsonPath.read<String>(body, "$.refresh_token") to kid(JsonPath.read(body, "$.access_token"))
            }

        start().use { context ->
            val mockMvc = mockMvc(context)
            val refreshed = tokenRequest(mockMvc, "grant_type" to "refresh_token", "refresh_token" to refreshToken)
            assertEquals(200, refreshed.status, refreshed.contentAsString)
            val body = refreshed.contentAsString
            assertEquals(kid, kid(JsonPath.read(body, "$.access_token")))
            assertNotEquals(refreshToken, JsonPath.read<String>(body, "$.refresh_token"))

            val replayed = tokenRequest(mockMvc, "grant_type" to "refresh_token", "refresh_token" to refreshToken)
            assertEquals(400, replayed.status, replayed.contentAsString)
            assertEquals("invalid_grant", JsonPath.read(replayed.contentAsString, "$.error"))
        }
    }

    companion object {
        private const val REDIRECT_URI = "http://localhost:3000"
        private const val CODE_VERIFIER = "restart-test-code-verifier-0123456789-abcdefghijklmnop"
        private val CODE_CHALLENGE: String =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(CODE_VERIFIER.toByteArray()))

        val postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")

        private val keyLocations: List<String> by lazy {
            val dir = Files.createTempDirectory("restart-keys")
            listOf("first.pem", "second.pem").map { PemKeys.writePem(dir, it).toUri().toString() }
        }

        @BeforeAll
        @JvmStatic
        fun beforeAll() {
            postgres.start()
        }

        @AfterAll
        @JvmStatic
        fun afterAll() {
            postgres.stop()
        }
    }
}
