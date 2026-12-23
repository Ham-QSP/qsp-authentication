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
package fr.f4fez.authorizationserver.registration

import org.hamcrest.Matchers.containsString
import org.hamcrest.Matchers.not
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.web.FilterChainProxy
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.web.WebAppConfiguration
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.testcontainers.containers.PostgreSQLContainer
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Registration is open: an invitation is ignored, whatever it is, and signaling is not asked. */
@SpringBootTest(
    properties = [
        "qsp.registration.enabled=true",
        "qsp.password-policy.min-length=12",
        "qsp.password-policy.min-uppercase=1",
        "qsp.password-policy.min-lowercase=1",
        "qsp.password-policy.min-digits=1",
        "qsp.password-policy.min-special=1",
        "qsp.password-policy.reject-username=true",
    ],
)
@WebAppConfiguration
class InvitationOpenSignupTest {
    @Autowired
    lateinit var context: WebApplicationContext

    @Autowired
    lateinit var securityFilterChain: FilterChainProxy

    @Autowired
    lateinit var mailer: RecordingRegistrationMailer

    @Autowired
    lateinit var checker: FakeInvitationChecker

    @Autowired
    lateinit var registrationService: RegistrationService

    private val mockMvc: MockMvc by lazy {
        MockMvcBuilders
            .webAppContextSetup(context)
            .addFilters<DefaultMockMvcBuilder>(securityFilterChain)
            .build()
    }

    @BeforeEach
    fun reset() {
        mailer.reset()
        checker.reset()
    }

    @Test
    fun `an invalid invitation is ignored and the signup is normal`() {
        val session = MockHttpSession()
        val html =
            mockMvc
                .perform(get("/signup").param("invitation", "bogus").session(session))
                .andExpect(status().isOk)
                .andExpect(content().string(containsString("name=\"password\"")))
                .andReturn()
                .response.contentAsString
        val token = assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html)).groupValues[1]

        mockMvc
            .perform(
                post("/signup")
                    .session(session)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("_csrf", token)
                    .param("callsign", "F4OPA")
                    .param("email", "f4opa@example.org")
                    .param("password", "Str0ng!Passw0rd")
                    .param("confirmPassword", "Str0ng!Passw0rd")
                    .param("invitation", "bogus"),
            ).andExpect(status().is3xxRedirection)

        assertNotNull(mailer.lastCodeFor("F4OPA"))
        assertTrue(checker.calls.isEmpty(), "signup must not depend on signaling when it is open")
    }

    @Test
    fun `a callsign invitation is ignored too, any callsign signs up and the invitation is not carried`() {
        checker.accept("code-imposing", "F4IMPOSED")
        val session = MockHttpSession()
        val html =
            mockMvc
                .perform(get("/signup").session(session))
                .andReturn()
                .response.contentAsString
        val token = assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html)).groupValues[1]

        mockMvc
            .perform(
                post("/signup")
                    .session(session)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .param("_csrf", token)
                    .param("callsign", "F4OPB")
                    .param("email", "f4opb@example.org")
                    .param("password", "Str0ng!Passw0rd")
                    .param("confirmPassword", "Str0ng!Passw0rd")
                    .param("invitation", "code-imposing"),
            ).andExpect(status().is3xxRedirection)
            .andExpect(redirectedUrl("/signup/verify?callsign=F4OPB"))

        assertNotNull(mailer.lastCodeFor("F4OPB"))
        assertTrue(checker.calls.isEmpty())
    }

    @Test
    fun `the pages ignore the invitation with no lock, no hidden field, no call to signaling`() {
        checker.accept("code-imposing", "F4IMPOSED")

        mockMvc
            .perform(get("/signup").param("invitation", "code-imposing"))
            .andExpect(status().isOk)
            .andExpect(content().string(not(containsString("readonly"))))
            .andExpect(content().string(not(containsString("F4IMPOSED"))))
        mockMvc
            .perform(get("/signup").param("invitation", " "))
            .andExpect(status().isOk)
        mockMvc
            .perform(get("/signup/verify").param("callsign", "F4OPC").param("invitation", "code-imposing"))
            .andExpect(status().isOk)
            .andExpect(content().string(not(containsString("value=\"code-imposing\""))))

        assertTrue(checker.calls.isEmpty())
    }

    @Test
    fun `the service ignores the invitation when verifying and resending`() {
        checker.accept("code-imposing", "F4IMPOSED")

        assertEquals(VerifyResult.Invalid, registrationService.verify("F4OPD", "123456", "code-imposing"))
        registrationService.resend("F4OPD", "code-imposing")

        assertTrue(checker.calls.isEmpty())
    }

    companion object {
        var postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")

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

        @DynamicPropertySource
        @JvmStatic
        fun configureProperties(registry: DynamicPropertyRegistry) {
            registry.add("spring.datasource.url", postgres::getJdbcUrl)
            registry.add("spring.datasource.username", postgres::getUsername)
            registry.add("spring.datasource.password", postgres::getPassword)
        }
    }
}
