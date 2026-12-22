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
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.testcontainers.containers.PostgreSQLContainer
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Registration is closed: only a visitor with a valid invitation can sign up. */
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
class InvitationSignupTest {
    @Autowired
    lateinit var context: WebApplicationContext

    @Autowired
    lateinit var securityFilterChain: FilterChainProxy

    @Autowired
    lateinit var mailer: RecordingRegistrationMailer

    @Autowired
    lateinit var checker: FakeInvitationChecker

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

    private val password = "Str0ng!Passw0rd"

    @BeforeEach
    fun reset() {
        mailer.reset()
        checker.reset()
    }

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

    private fun signup(
        callsign: String,
        invitation: String?,
    ) = submit(
        "/signup",
        *listOfNotNull(
            "callsign" to callsign,
            "email" to "${callsign.trim().lowercase()}@example.org",
            "password" to password,
            "confirmPassword" to password,
            invitation?.let { "invitation" to it },
        ).toTypedArray(),
    )

    private fun registrationCount() =
        jdbcTemplate.queryForObject("select count(*) from qsp_auth_registrations", Int::class.java)

    private fun userCount(callsign: String) =
        jdbcTemplate.queryForObject(
            "select count(*) from qsp_auth_users where upper(username) = ?",
            Int::class.java,
            callsign,
        )

    @Test
    fun `a valid invitation lets the visitor sign up and the invitation follows the redirection`() {
        checker.accept("code-A")

        signup("F4INA", "code-A")
            .andExpect(status().is3xxRedirection)
            .andExpect(redirectedUrl("/signup/verify?callsign=F4INA&invitation=code-A"))

        assertNotNull(mailer.lastCodeFor("F4INA"))
    }

    @Test
    fun `the verification page keeps the invitation in a hidden field`() {
        mockMvc
            .perform(get("/signup/verify").param("callsign", "F4INB").param("invitation", "code-B"))
            .andExpect(status().isOk)
            .andExpect(content().string(containsString("name=\"invitation\"")))
            .andExpect(content().string(containsString("value=\"code-B\"")))
            .andExpect(content().string(containsString("name=\"code\"")))
    }

    @Test
    fun `the whole sign-up works with a valid invitation, including a resend`() {
        checker.accept("code-C")
        signup("F4INC", "code-C").andExpect(status().is3xxRedirection)

        submit("/signup/resend", "callsign" to "F4INC", "invitation" to "code-C")
            .andExpect(status().isOk)
            .andExpect(content().string(containsString("name=\"code\"")))

        submit(
            "/signup/verify",
            "callsign" to "F4INC",
            "code" to mailer.lastCodeFor("F4INC")!!,
            "invitation" to "code-C",
        ).andExpect(status().isOk)
            .andExpect(content().string(containsString("F4INC")))

        assertEquals(1, userCount("F4INC"))
    }

    @Test
    fun `an invalid invitation shows the dedicated message and creates nothing`() {
        val before = registrationCount()

        signup("F4IND", "nope")
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("This invitation is no longer valid")))
            .andExpect(content().string(not(containsString("nope"))))

        assertEquals(before, registrationCount())
        assertTrue(mailer.codes.isEmpty() && mailer.notices.isEmpty())
    }

    @Test
    fun `an empty invitation is like no invitation`() {
        signup("F4INE", "")
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))
        assertTrue(checker.calls.isEmpty())
    }

    @Test
    fun `without invitation the closed message stays`() {
        signup("F4INF", null)
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("Registration is not possible")))
            .andExpect(content().string(not(containsString("no longer valid"))))
    }

    @Test
    fun `the signup page with a valid link invitation shows the form with a free callsign`() {
        checker.accept("code-G")

        mockMvc
            .perform(get("/signup").param("invitation", "code-G"))
            .andExpect(status().isOk)
            .andExpect(content().string(containsString("name=\"password\"")))
            .andExpect(content().string(containsString("name=\"invitation\"")))
            .andExpect(content().string(not(containsString("readonly"))))
    }

    @Test
    fun `the signup page with a callsign invitation prefills and locks the callsign`() {
        checker.accept("code-H", "F4INH")

        mockMvc
            .perform(get("/signup").param("invitation", "code-H"))
            .andExpect(status().isOk)
            .andExpect(content().string(containsString("value=\"F4INH\"")))
            .andExpect(content().string(containsString("readonly")))
    }

    @Test
    fun `the signup page with an invalid invitation shows the dedicated closed message`() {
        mockMvc
            .perform(get("/signup").param("invitation", "nope"))
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("This invitation is no longer valid")))
            .andExpect(content().string(not(containsString("name=\"password\""))))
    }

    @Test
    fun `another callsign than the one of the invitation is refused with a form error`() {
        checker.accept("code-I", "F4INI")
        val before = registrationCount()

        signup("F4OTHER", "code-I")
            .andExpect(status().isBadRequest)
            .andExpect(content().string(containsString("This invitation is for another callsign")))
            .andExpect(content().string(containsString("value=\"F4INI\"")))
            .andExpect(content().string(containsString("readonly")))

        assertEquals(before, registrationCount())
        assertTrue(mailer.codes.isEmpty())
    }

    @Test
    fun `the callsign of the invitation is compared in normalized form`() {
        checker.accept("code-J", "F4INJ")

        signup(" f4inj ", "code-J").andExpect(status().is3xxRedirection)
    }

    @Test
    fun `an invitation that became invalid between the request and the validation creates no account`() {
        checker.accept("code-K")
        signup("F4INK", "code-K").andExpect(status().is3xxRedirection)
        val code = mailer.lastCodeFor("F4INK")!!
        checker.revoke("code-K")

        submit("/signup/verify", "callsign" to "F4INK", "code" to code, "invitation" to "code-K")
            .andExpect(status().isBadRequest)
            .andExpect(content().string(containsString("The code is invalid or expired")))

        assertEquals(0, userCount("F4INK"))
        assertEquals(VerifyResult.Invalid, registrationService.verify("F4INK", code, "code-K"))
    }

    @Test
    fun `an invitation that stopped being valid refuses a resend`() {
        checker.accept("code-L")
        signup("F4INL", "code-L").andExpect(status().is3xxRedirection)
        checker.revoke("code-L")

        submit("/signup/resend", "callsign" to "F4INL", "invitation" to "code-L")
            .andExpect(status().isForbidden)
            .andExpect(content().string(containsString("This invitation is no longer valid")))
    }

    @Test
    fun `a validation for another callsign than the one of the invitation is refused`() {
        checker.accept("code-M", "F4INM")

        assertEquals(VerifyResult.Invalid, registrationService.verify("F4OTHER", "123456", "code-M"))
        assertEquals(listOf("code-M"), checker.calls)
    }

    @Test
    fun `a blank invitation is like no invitation for the service`() {
        assertFailsWith<RegistrationClosedException> {
            registrationService.request("F4INN", "f4inn@example.org", password, "  ")
        }
        assertFailsWith<RegistrationClosedException> { registrationService.verify("F4INN", "123456", "  ") }
        assertFailsWith<RegistrationClosedException> { registrationService.resend("F4INN", "  ") }
        assertTrue(checker.calls.isEmpty())
    }

    @Test
    fun `a password mismatch keeps the form with a link invitation and its hidden field`() {
        checker.accept("code-O")

        submit(
            "/signup",
            "callsign" to "F4INO",
            "email" to "f4ino@example.org",
            "password" to password,
            "confirmPassword" to "${password}x",
            "invitation" to "code-O",
        ).andExpect(status().isBadRequest)
            .andExpect(content().string(containsString("value=\"F4INO\"")))
            .andExpect(content().string(containsString("value=\"code-O\"")))
            .andExpect(content().string(not(containsString("readonly"))))
    }

    @Test
    fun `a password mismatch with a callsign invitation shows the locked callsign of the invitation`() {
        checker.accept("code-P", "F4INP")

        submit(
            "/signup",
            "callsign" to "F4WRONG",
            "email" to "f4inp@example.org",
            "password" to password,
            "confirmPassword" to "${password}x",
            "invitation" to "code-P",
        ).andExpect(status().isBadRequest)
            .andExpect(content().string(containsString("value=\"F4INP\"")))
            .andExpect(content().string(containsString("readonly")))
    }

    @Test
    fun `a password mismatch with an invitation that is not valid shows the typed callsign unlocked`() {
        submit(
            "/signup",
            "callsign" to "F4INQ",
            "email" to "f4inq@example.org",
            "password" to password,
            "confirmPassword" to "${password}x",
            "invitation" to "nope",
        ).andExpect(status().isBadRequest)
            .andExpect(content().string(containsString("value=\"F4INQ\"")))
            .andExpect(content().string(not(containsString("readonly"))))
    }

    @Test
    fun `a blank invitation on the signup page is not checked and imposes nothing`() {
        mockMvc
            .perform(get("/signup").param("invitation", "  "))
            .andExpect(status().isOk)
            .andExpect(content().string(not(containsString("readonly"))))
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
