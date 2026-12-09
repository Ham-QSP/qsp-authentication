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
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.web.FilterChainProxy
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.web.WebAppConfiguration
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.server.ResponseStatusException
import org.testcontainers.containers.PostgreSQLContainer
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * With qsp.registration.enabled=false the registration code stays in place, but every page and every
 * submission of /signup is refused with a message, and nothing is created or sent.
 */
@SpringBootTest(
    properties = [
        "qsp.registration.enabled=false",
        "qsp.password-policy.min-length=12",
        "qsp.password-policy.min-uppercase=1",
        "qsp.password-policy.min-lowercase=1",
        "qsp.password-policy.min-digits=1",
        "qsp.password-policy.min-special=1",
        "qsp.password-policy.reject-username=true",
    ],
)
@WebAppConfiguration
class SignupDisabledTest {
    @Autowired
    lateinit var context: WebApplicationContext

    @Autowired
    lateinit var securityFilterChain: FilterChainProxy

    @Autowired
    lateinit var mailer: RecordingRegistrationMailer

    @Autowired
    lateinit var jdbcTemplate: JdbcTemplate

    @Autowired
    lateinit var registrationService: RegistrationService

    private val mockMvc: MockMvc by lazy {
        MockMvcBuilders
            .webAppContextSetup(context)
            .addFilters<DefaultMockMvcBuilder>(securityFilterChain)
            .build()
    }

    @BeforeEach
    fun resetMailer() = mailer.reset()

    /** A CSRF token from the login page, since the closed pages have no form to take one from. */
    private fun submit(
        path: String,
        vararg params: Pair<String, String>,
    ): ResultActions {
        val session = MockHttpSession()
        val html =
            mockMvc
                .perform(get("/login").session(session))
                .andReturn()
                .response.contentAsString
        val token = assertNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(html)).groupValues[1]
        return mockMvc.perform(
            post(path)
                .session(session)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("_csrf", token)
                .apply { params.forEach { (name, value) -> param(name, value) } },
        )
    }

    private fun registrationCount() =
        jdbcTemplate.queryForObject("select count(*) from qsp_auth_registrations", Int::class.java)

    @Test
    fun `the signup page shows that registration is not possible instead of the form`() {
        mockMvc
            .perform(get("/signup"))
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("class=\"auth-card\"")))
            .andExpect(content().string(containsString("Registration is not possible")))
            .andExpect(content().string(not(containsString("name=\"callsign\""))))
            .andExpect(content().string(not(containsString("name=\"password\""))))
            .andExpect(content().string(containsString("href=\"/login\"")))
    }

    @Test
    fun `the verification page shows the same message`() {
        mockMvc
            .perform(get("/signup/verify").param("callsign", "F4ABC"))
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))
            .andExpect(content().string(not(containsString("name=\"code\""))))
    }

    @Test
    fun `submitting the signup form is refused and creates nothing`() {
        val before = registrationCount()

        submit(
            "/signup",
            "callsign" to "F4ABC",
            "email" to "f4abc@example.org",
            "password" to "Str0ng!Passw0rd",
            "confirmPassword" to "Str0ng!Passw0rd",
        ).andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))

        assertEquals(before, registrationCount())
        assertTrue(mailer.codes.isEmpty() && mailer.notices.isEmpty(), "no e-mail must be sent")
    }

    @Test
    fun `verifying a code and asking for a new one are refused`() {
        submit("/signup/verify", "callsign" to "F4ABC", "code" to "123456")
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))

        submit("/signup/resend", "callsign" to "F4ABC")
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))

        assertTrue(mailer.codes.isEmpty() && mailer.notices.isEmpty(), "no e-mail must be sent")
    }

    @Test
    fun `the service itself refuses to register when registration is closed`() {
        val before = registrationCount()

        val error =
            assertFailsWith<ResponseStatusException> {
                registrationService.request("F4ABC", "f4abc@example.org", "Str0ng!Passw0rd")
            }

        assertEquals(HttpStatus.FORBIDDEN, error.statusCode)
        assertFailsWith<ResponseStatusException> { registrationService.verify("F4ABC", "123456") }
        assertFailsWith<ResponseStatusException> { registrationService.resend("F4ABC") }
        assertEquals(before, registrationCount())
    }

    @Test
    fun `the password reset stays available`() {
        mockMvc.perform(get("/password/forgot")).andExpect(status().isOk)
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
