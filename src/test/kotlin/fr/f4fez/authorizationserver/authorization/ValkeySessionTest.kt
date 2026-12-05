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

import fr.f4fez.authorizationserver.AuthenticationApplication
import fr.f4fez.authorizationserver.ValkeyContainerSupport
import fr.f4fez.authorizationserver.user.CreateUserRequest
import fr.f4fez.authorizationserver.user.UpdateUserRequest
import fr.f4fez.authorizationserver.user.UserService
import jakarta.servlet.http.Cookie
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextImpl
import org.springframework.security.web.FilterChainProxy
import org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY
import org.springframework.session.FindByIndexNameSessionRepository
import org.springframework.session.MapSession
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.testcontainers.containers.PostgreSQLContainer
import java.time.LocalDateTime
import java.util.Optional
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * HTTP sessions with the Valkey store: two application contexts on one Valkey, as two instances behind one address.
 *
 * Each [Browser] carries its `SESSION` cookie from one instance to the other, so every step that reads the session
 * on the other instance proves that its content went through Valkey and came back.
 */
class ValkeySessionTest {
    /** A visitor keeping the session cookie across requests, whichever instance answers. */
    private class Browser {
        var cookie: Cookie? = null

        fun perform(
            mockMvc: MockMvc,
            request: MockHttpServletRequestBuilder,
        ) = mockMvc
            .perform(request.apply { cookie?.let { cookie(it) } })
            .andReturn()
            .response
            .also { response -> response.getCookie(SESSION_COOKIE)?.let { cookie = it.takeIf { it.maxAge != 0 } } }

        fun csrfToken(
            mockMvc: MockMvc,
            page: String,
        ): String {
            val html = perform(mockMvc, get(page).accept(MediaType.TEXT_HTML)).contentAsString
            return assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html), html).groupValues[1]
        }

        fun login(
            mockMvc: MockMvc,
            username: String,
            password: String = PASSWORD,
        ) = perform(
            mockMvc,
            post("/login")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("username", username)
                .param("password", password)
                .param("_csrf", csrfToken(mockMvc, "/login")),
        )

        /** The status of an endpoint open to any authenticated user. */
        fun currentUserStatus(mockMvc: MockMvc) =
            perform(mockMvc, get("/users/@me").accept(MediaType.APPLICATION_JSON)).status
    }

    private fun createUser(
        username: String,
        passwordExpiration: LocalDateTime? = null,
    ) {
        val users = first.getBean(UserService::class.java)
        val user =
            users.create(
                CreateUserRequest(username = username, password = PASSWORD, email = "$username@localhost"),
            )
        if (passwordExpiration != null) {
            users.update(
                user.id!!,
                UpdateUserRequest(
                    email = user.email,
                    enabled = true,
                    passwordExpiration = Optional.of(passwordExpiration),
                ),
            )
        }
    }

    private fun authorize(prompt: String?) =
        get("/oauth2/authorize")
            .queryParam("response_type", "code")
            .queryParam("client_id", "portal")
            .queryParam("scope", "openid")
            .queryParam("redirect_uri", "http://localhost:3000")
            .queryParam("state", "state_1")
            .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
            .queryParam("code_challenge_method", "S256")
            .apply { prompt?.let { queryParam("prompt", it) } }

    @Test
    fun `a session opened by a login on one instance is accepted by another instance`() {
        createUser("session_shared")
        val browser = Browser()

        assertEquals("/", browser.login(firstMvc, "session_shared").redirectedUrl)

        val response = browser.perform(secondMvc, get("/users/@me").accept(MediaType.APPLICATION_JSON))
        assertEquals(200, response.status, response.contentAsString)
        assertTrue(response.contentAsString.contains("SESSION_SHARED"), response.contentAsString)
    }

    @Test
    fun `signing in after the signup resumes the authorization request saved by another instance`() {
        createUser("session_signup")
        val browser = Browser()
        assertEquals("/signup", browser.perform(firstMvc, authorize("create")).redirectedUrl)

        val resumed = assertNotNull(browser.login(secondMvc, "session_signup").redirectedUrl)

        assertTrue(resumed.contains("/oauth2/authorize"), "Resumed $resumed")
        val redirect = assertNotNull(browser.perform(firstMvc, get(resumed)).redirectedUrl)
        assertTrue(
            redirect.startsWith("http://localhost:3000") && redirect.contains("code="),
            "Redirected to $redirect",
        )
    }

    @Test
    fun `a login error is shown by another instance`() {
        createUser("session_error")
        val browser = Browser()

        assertEquals("/login?error", browser.login(firstMvc, "session_error", "wrong").redirectedUrl)

        val page = browser.perform(secondMvc, get("/login?error")).contentAsString
        assertTrue(page.contains("Invalid credentials"), page)
    }

    @Test
    fun `an expired password is renewed across instances and the saved request resumes`() {
        createUser("session_expired", LocalDateTime.now().minusDays(1))
        val browser = Browser()
        browser.perform(firstMvc, get("/users").header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE))

        assertEquals("/password", browser.login(firstMvc, "session_expired").redirectedUrl)

        val page = browser.perform(secondMvc, get("/password").accept(MediaType.TEXT_HTML))
        assertEquals(200, page.status)
        assertTrue(page.contentAsString.contains("The password of SESSION_EXPIRED has expired"), page.contentAsString)
        val changed =
            browser.perform(
                secondMvc,
                post("/password")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("newPassword", "new_password")
                    .param("confirmPassword", "new_password")
                    .param("_csrf", browser.csrfToken(secondMvc, "/password")),
            )
        assertEquals(200, changed.status, changed.contentAsString)

        val redirect = browser.login(firstMvc, "session_expired", "new_password").redirectedUrl
        assertTrue(redirect.orEmpty().contains("/users"), "Redirected to $redirect")
    }

    @Test
    fun `ending the sessions of a user, in any case, leaves the sessions of other users`() {
        createUser("F4VFA")
        createUser("session_other")
        val upperCase = Browser().apply { login(firstMvc, "F4VFA") }
        val mixedCase = Browser().apply { login(secondMvc, "f4Vfa") }
        val other = Browser().apply { login(firstMvc, "session_other") }
        listOf(upperCase, mixedCase, other).forEach { assertEquals(200, it.currentUserStatus(secondMvc)) }

        second.getBean(UserSessionRevoker::class.java).endSessionsOf("f4vfa")

        assertEquals(401, upperCase.currentUserStatus(firstMvc))
        assertEquals(401, mixedCase.currentUserStatus(secondMvc))
        assertEquals(200, other.currentUserStatus(firstMvc))
    }

    @Test
    fun `sessions are indexed under the normalized username whatever the case of the authentication name`() {
        val session = MapSession()
        val authentication = UsernamePasswordAuthenticationToken.authenticated("f4Vfa", null, emptyList())
        session.setAttribute(SPRING_SECURITY_CONTEXT_KEY, SecurityContextImpl(authentication))

        assertEquals(
            mapOf(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME to "F4VFA"),
            NormalizedPrincipalNameIndexResolver().resolveIndexesFor(session),
        )
    }

    companion object {
        private const val SESSION_COOKIE = "SESSION"
        private const val PASSWORD = "secret"

        private val postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")
        private lateinit var first: ConfigurableApplicationContext
        private lateinit var second: ConfigurableApplicationContext
        private lateinit var firstMvc: MockMvc
        private lateinit var secondMvc: MockMvc

        private fun start(): ConfigurableApplicationContext {
            val properties =
                mapOf(
                    "server.port" to "0",
                    "spring.datasource.url" to postgres.jdbcUrl,
                    "spring.datasource.username" to postgres.username,
                    "spring.datasource.password" to postgres.password,
                ) + ValkeyContainerSupport.properties()
            val args = properties.map { (name, value) -> "--$name=$value" }
            return SpringApplicationBuilder(AuthenticationApplication::class.java).run(*args.toTypedArray())
        }

        /** The session filter in front of the security filters, as the servlet container orders them. */
        private fun mockMvc(context: ConfigurableApplicationContext): MockMvc =
            MockMvcBuilders
                .webAppContextSetup(context as WebApplicationContext)
                .addFilters<DefaultMockMvcBuilder>(
                    context.getBean(SessionRepositoryFilter::class.java),
                    context.getBean(FilterChainProxy::class.java),
                ).build()

        @BeforeAll
        @JvmStatic
        fun beforeAll() {
            postgres.start()
            first = start()
            second = start()
            firstMvc = mockMvc(first)
            secondMvc = mockMvc(second)
        }

        @AfterAll
        @JvmStatic
        fun afterAll() {
            if (::second.isInitialized) second.close()
            if (::first.isInitialized) first.close()
            postgres.stop()
        }
    }
}
