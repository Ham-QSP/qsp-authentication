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
package fr.f4fez.authorizationserver.user

import fr.f4fez.authorizationserver.authorization.AuthorizationServiceContract
import fr.f4fez.authorizationserver.authorization.RevocableAuthorizationService
import fr.f4fez.authorizationserver.authorization.RevocableConsentService
import fr.f4fez.authorizationserver.authorization.UserAccessRevoker
import fr.f4fez.authorizationserver.authorization.UserSessionRevoker
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.doThrow
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.context.annotation.Primary
import org.springframework.dao.QueryTimeoutException
import org.springframework.http.HttpStatus
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.server.ResponseStatusException
import org.testcontainers.containers.PostgreSQLContainer
import java.time.LocalDateTime
import java.util.Optional
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@SpringBootTest
@Import(UserAccessRevocationTest.RecordingSessions::class)
@ExtendWith(OutputCaptureExtension::class)
class UserAccessRevocationTest {
    class RecordingSessionRevoker : UserSessionRevoker {
        val ended = CopyOnWriteArrayList<String>()

        override fun endSessionsOf(username: String) {
            ended += username
        }
    }

    @TestConfiguration
    class RecordingSessions {
        @Bean
        @Primary
        fun recordingSessionRevoker() = RecordingSessionRevoker()
    }

    @Autowired lateinit var userService: UserService

    @MockitoSpyBean lateinit var authorizations: RevocableAuthorizationService

    @Autowired lateinit var consents: RevocableConsentService

    @Autowired lateinit var sessions: RecordingSessionRevoker

    @Autowired lateinit var transactionManager: PlatformTransactionManager

    private val builder =
        object : AuthorizationServiceContract() {
            init {
                // The service under test uses the real clock: the tokens must not be expired already
                clock.advance(java.time.Duration.between(clock.instant(), java.time.Instant.now()))
            }

            override fun service(clock: java.time.Clock) = error("not used")
        }

    private var counter = 0

    private fun newUser(): User {
        val name = "revoke_${System.nanoTime()}_${counter++}"
        return userService.create(CreateUserRequest(name, "secret", "$name@localhost", true))
    }

    /** Stores an authorization and a consent for [user], and an authorization for somebody else. */
    private fun givenAccessOf(user: User): OAuth2Authorization {
        val authorization = builder.authorization(user.username)
        authorizations.save(authorization)
        authorizations.save(builder.authorization("SOMEONE_ELSE", id = "other-${user.username}"))
        consents.save(OAuth2AuthorizationConsent.withId("portal-id", user.username).scope("openid").build())
        sessions.ended.clear()
        return authorization
    }

    private fun assertRevoked(
        user: User,
        authorization: OAuth2Authorization,
    ) {
        assertNull(authorizations.findById(authorization.id), "authorization of ${user.username}")
        assertEquals(listOf(user.username), sessions.ended.toList())
        assertNotNull(authorizations.findById("other-${user.username}"), "another user's authorization")
    }

    private fun assertNothingRevoked(
        user: User,
        authorization: OAuth2Authorization,
    ) {
        assertNotNull(authorizations.findById(authorization.id), "authorization of ${user.username}")
        assertTrue(sessions.ended.isEmpty(), "sessions ended: ${sessions.ended}")
    }

    private fun consentKept(user: User) = consents.findById("portal-id", user.username) != null

    private fun update(
        user: User,
        enabled: Boolean = true,
        email: String = user.email,
        password: String? = null,
        roles: Set<String>? = null,
    ) = userService.update(
        user.id!!,
        UpdateUserRequest(email = email, enabled = enabled, password = password, roles = roles),
    )

    @Test
    fun `disabling the account revokes its access and keeps the consent`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        update(user, enabled = false)
        assertRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `setting a password through update revokes its access`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        update(user, password = "another")
        assertRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `an update of the roles or the email revokes nothing`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        update(user, email = "changed-${user.email}", roles = setOf("ROLE_USER"))
        assertNothingRevoked(user, authorization)
    }

    @Test
    fun `an update of an already disabled account does not revoke again`() {
        val user = newUser()
        update(user, enabled = false)
        val authorization = givenAccessOf(user)
        update(user, enabled = false, email = "changed-${user.email}")
        assertNothingRevoked(user, authorization)
    }

    @Test
    fun `changing the password revokes the access of the stored username whatever the case typed`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        userService.changePassword(user.username.lowercase(), ChangePasswordRequest("secret", "another"))
        assertRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `resetting the password revokes the access`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        userService.resetPassword(user.username.lowercase(), "another")
        assertRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `renewing an expired password revokes the access`() {
        val user = newUser()
        update(user, password = "temporary")
        val authorization = givenAccessOf(user)
        userService.renewExpiredPassword(user.username.lowercase(), "another")
        assertRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `renewing the expired password of a deleted user is rejected`() {
        val user = newUser()
        userService.delete(user.id!!)
        val e = assertFailsWith<ResponseStatusException> { userService.renewExpiredPassword(user.username, "another") }
        assertEquals(HttpStatus.NOT_FOUND, e.statusCode)
    }

    @Test
    fun `deleting the user revokes its access and forgets its consent`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        userService.delete(user.id!!)
        assertRevoked(user, authorization)
        assertFalse(consentKept(user))
    }

    @Test
    fun `a rolled back change revokes nothing`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        val template = TransactionTemplate(transactionManager)
        listOf<() -> Unit>(
            { userService.changePassword(user.username, ChangePasswordRequest("secret", "another")) },
            { userService.resetPassword(user.username, "another") },
            { update(user, enabled = false) },
            { userService.delete(user.id!!) },
        ).forEach { action ->
            assertFailsWith<IllegalStateException> {
                template.executeWithoutResult {
                    action()
                    error("rollback")
                }
            }
        }
        assertNothingRevoked(user, authorization)
        assertTrue(consentKept(user))
    }

    @Test
    fun `a committed transaction revokes only once it is committed`() {
        val user = newUser()
        val authorization = givenAccessOf(user)
        TransactionTemplate(transactionManager).executeWithoutResult {
            userService.resetPassword(user.username, "another")
            assertNothingRevoked(user, authorization)
        }
        assertRevoked(user, authorization)
    }

    @Test
    fun `a failing authorization service neither fails the change nor skips the other steps`(output: CapturedOutput) {
        val user = newUser()
        givenAccessOf(user)
        doThrow(QueryTimeoutException("valkey is down")).`when`(authorizations).revokeAllFor(anyString())

        userService.changePassword(user.username, ChangePasswordRequest("secret", "another"))

        assertEquals(listOf(user.username), sessions.ended.toList())
        assertTrue(output.all.lines().any { "ERROR" in it && user.username in it && "QueryTimeoutException" in it })
        assertFalse(output.all.contains("valkey is down"), "the exception message may carry sensitive data")

        userService.delete(user.id!!)
        assertFalse(consentKept(user))
    }

    @Test
    fun `each step of the revoker runs even when another fails`() {
        val calls = mutableListOf<String>()
        val failing =
            UserAccessRevoker(
                authorizations =
                    object : RevocableAuthorizationService by authorizations {
                        override fun revokeAllFor(principalName: String): Unit = throw QueryTimeoutException("a")
                    },
                consents =
                    object : RevocableConsentService by consents {
                        override fun removeAllFor(principalName: String): Unit = throw QueryTimeoutException("c")
                    },
                sessions = UserSessionRevoker { calls += "sessions" },
            )
        failing.revokeAndForgetConsents("ANYONE")
        assertEquals(listOf("sessions"), calls)

        val onlyConsentsWork =
            UserAccessRevoker(
                authorizations =
                    object : RevocableAuthorizationService by authorizations {
                        override fun revokeAllFor(principalName: String): Unit = throw QueryTimeoutException("a")
                    },
                consents =
                    object : RevocableConsentService by consents {
                        override fun removeAllFor(principalName: String) {
                            calls += "consents"
                        }
                    },
                sessions = UserSessionRevoker { throw QueryTimeoutException("s") },
            )
        onlyConsentsWork.revokeAndForgetConsents("ANYONE")
        assertEquals(listOf("sessions", "consents"), calls)
    }

    @Test
    fun `a failure that is not a store failure is not swallowed`() {
        val buggy =
            UserAccessRevoker(
                authorizations = authorizations,
                consents = consents,
                sessions = UserSessionRevoker { error("a bug") },
            )

        assertFailsWith<IllegalStateException> { buggy.revoke("ANYONE") }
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
