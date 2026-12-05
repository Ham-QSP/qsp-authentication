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
import fr.f4fez.authorizationserver.AuthenticationApplication
import fr.f4fez.authorizationserver.ValkeyContainerSupport
import fr.f4fez.authorizationserver.user.ChangePasswordRequest
import fr.f4fez.authorizationserver.user.CreateUserRequest
import fr.f4fez.authorizationserver.user.UserService
import fr.f4fez.authorizationserver.user.Usernames
import jakarta.servlet.http.Cookie
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.http.MediaType
import org.springframework.security.web.FilterChainProxy
import org.springframework.session.FindByIndexNameSessionRepository
import org.springframework.session.Session
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.util.HtmlUtils
import org.springframework.web.util.UriComponentsBuilder
import org.testcontainers.containers.PostgreSQLContainer
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** What a password change ends, on the Valkey store: refresh tokens, authorizations and login sessions. */
class RevocationFlowTest {
    /** A visitor keeping the session cookie across requests. */
    private class Browser(
        private val mockMvc: MockMvc,
    ) {
        var cookie: Cookie? = null

        fun perform(request: MockHttpServletRequestBuilder) =
            mockMvc
                .perform(request.apply { cookie?.let { cookie(it) } })
                .andReturn()
                .response
                .also { response -> response.getCookie(SESSION_COOKIE)?.let { cookie = it.takeIf { it.maxAge != 0 } } }

        fun csrfToken(page: String): String {
            val html = perform(get(page).accept(MediaType.TEXT_HTML)).contentAsString
            return assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html), html).groupValues[1]
        }

        fun login(
            username: String,
            password: String,
        ) = perform(
            post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("username", username)
                .param("password", password)
                .param("_csrf", csrfToken("/login")),
        )

        fun currentUserStatus() = perform(get("/users/@me").accept(MediaType.APPLICATION_JSON)).status

        fun authorizationCode(): String {
            val consentUrl =
                perform(
                    get("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "portal")
                        .queryParam("scope", "openid profile")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("state", "revocation_state")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"),
                ).redirectedUrl!!
            assertTrue(consentUrl.contains("/oauth2/consent"), consentUrl)
            val html = perform(get(URI.create(consentUrl))).contentAsString
            val form = assertNotNull(Regex("""<form[^>]*>.*?</form>""", RegexOption.DOT_MATCHES_ALL).find(html)).value
            val request = post("/oauth2/authorize").contentType(MediaType.APPLICATION_FORM_URLENCODED)
            Regex("""<input[^>]*type="hidden"[^>]*>""").findAll(form).forEach { input ->
                fun attribute(name: String) =
                    Regex("""\s$name="([^"]*)"""")
                        .find(input.value)
                        ?.groupValues
                        ?.get(1)
                        ?.let(HtmlUtils::htmlUnescape)
                request.param(attribute("name")!!, attribute("value") ?: "")
            }
            val redirect = perform(request).redirectedUrl!!
            assertTrue(redirect.startsWith(REDIRECT_URI), redirect)
            val code =
                UriComponentsBuilder
                    .fromUriString(redirect)
                    .build()
                    .queryParams
                    .getFirst("code")
            return assertNotNull(code, redirect)
        }
    }

    private fun tokenRequest(vararg parameters: Pair<String, String>) =
        mockMvc
            .perform(
                post("/oauth2/token")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("client_id", "portal")
                    .apply { parameters.forEach { (name, value) -> param(name, value) } },
            ).andReturn()
            .response

    private fun createUser(username: String) {
        context
            .getBean(UserService::class.java)
            .create(CreateUserRequest(username = username, password = PASSWORD, email = "$username@localhost"))
    }

    private fun authorizationKeys(): Set<String> =
        context.getBean(StringRedisTemplate::class.java).keys("qsp:authz:id:*")

    @Test
    fun `a password change refuses the refresh token, removes the authorization and ends the login session`() {
        createUser("revocation_user")
        val browser = Browser(mockMvc)
        browser.login("revocation_user", PASSWORD)
        val tokens =
            tokenRequest(
                "grant_type" to "authorization_code",
                "code" to browser.authorizationCode(),
                "redirect_uri" to REDIRECT_URI,
                "code_verifier" to CODE_VERIFIER,
            )
        assertEquals(200, tokens.status, tokens.contentAsString)
        val refreshToken = JsonPath.read<String>(tokens.contentAsString, "$.refresh_token")
        val template = context.getBean(StringRedisTemplate::class.java)
        val userKey = "qsp:authz:user:${Usernames.normalize("revocation_user")}"
        assertTrue(template.opsForSet().size(userKey)!! > 0, "The authorization is indexed for the user")
        assertTrue(authorizationKeys().isNotEmpty())
        assertEquals(200, browser.currentUserStatus())

        context
            .getBean(UserService::class.java)
            .changePassword("revocation_user", ChangePasswordRequest(PASSWORD, "another_password_1"))

        val refreshed = tokenRequest("grant_type" to "refresh_token", "refresh_token" to refreshToken)
        assertEquals(400, refreshed.status, refreshed.contentAsString)
        assertEquals("invalid_grant", JsonPath.read(refreshed.contentAsString, "$.error"))
        assertTrue(template.opsForSet().members(userKey).isNullOrEmpty(), "No authorization left for the user")
        assertEquals(401, browser.currentUserStatus())
    }

    @Test
    fun `a password change made by the signed-in user through the page succeeds and ends their sessions`() {
        createUser("self_service_user")
        val browser = Browser(mockMvc)
        browser.login("self_service_user", PASSWORD)
        assertEquals(200, browser.currentUserStatus())
        val sessions = context.getBean(FindByIndexNameSessionRepository::class.java)
        val principal = Usernames.normalize("self_service_user")
        assertEquals(1, sessions.findByPrincipalName(principal).size)
        val oldCookie = browser.cookie

        val response =
            browser.perform(
                post("/password")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("currentPassword", PASSWORD)
                    .param("newPassword", "another_password_1")
                    .param("confirmPassword", "another_password_1")
                    .param("_csrf", browser.csrfToken("/password")),
            )

        assertTrue(response.status < 400, "Status ${response.status}: ${response.contentAsString}")
        assertTrue(sessions.findByPrincipalName(principal).isEmpty(), "No session left for the user")
        browser.cookie = oldCookie
        assertEquals(401, browser.currentUserStatus())
    }

    companion object {
        private const val SESSION_COOKIE = "SESSION"
        private const val PASSWORD = "secret_password_1"
        private const val REDIRECT_URI = "http://localhost:3000"
        private const val CODE_VERIFIER = "revocation-test-code-verifier-0123456789-abcdefghijklmnop"
        private val CODE_CHALLENGE: String =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(CODE_VERIFIER.toByteArray()))

        private val postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")
        private lateinit var context: ConfigurableApplicationContext
        private lateinit var mockMvc: MockMvc

        @BeforeAll
        @JvmStatic
        fun beforeAll() {
            postgres.start()
            val properties =
                mapOf(
                    "server.port" to "0",
                    "spring.datasource.url" to postgres.jdbcUrl,
                    "spring.datasource.username" to postgres.username,
                    "spring.datasource.password" to postgres.password,
                ) + ValkeyContainerSupport.properties()
            context =
                SpringApplicationBuilder(AuthenticationApplication::class.java)
                    .run(*properties.map { (name, value) -> "--$name=$value" }.toTypedArray())
            mockMvc =
                MockMvcBuilders
                    .webAppContextSetup(context as WebApplicationContext)
                    .addFilters<DefaultMockMvcBuilder>(
                        context.getBean(SessionRepositoryFilter::class.java),
                        context.getBean(FilterChainProxy::class.java),
                    ).build()
        }

        @AfterAll
        @JvmStatic
        fun afterAll() {
            if (::context.isInitialized) context.close()
            postgres.stop()
        }
    }
}
