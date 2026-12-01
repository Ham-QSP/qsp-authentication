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
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.context.ConfigurableApplicationContext
import org.springframework.data.redis.RedisConnectionFailureException
import org.springframework.data.redis.connection.RedisConnectionFactory
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.session.SessionRepository
import org.springframework.session.data.redis.RedisIndexedSessionRepository
import org.springframework.session.web.http.SessionRepositoryFilter
import org.testcontainers.containers.PostgreSQLContainer
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class StoreSelectionTest {
    private fun start(properties: Map<String, String> = emptyMap()): ConfigurableApplicationContext {
        val args =
            (
                mapOf(
                    "server.port" to "0",
                    "spring.datasource.url" to postgres.jdbcUrl,
                    "spring.datasource.username" to postgres.username,
                    "spring.datasource.password" to postgres.password,
                ) + properties
            ).map { (name, value) -> "--$name=$value" }
        return SpringApplicationBuilder(AuthenticationApplication::class.java).run(*args.toTypedArray())
    }

    @Test
    fun `the default store activates nothing from Redis or Spring Session`() {
        start().use { context ->
            assertEquals(0, context.getBeanNamesForType(RedisConnectionFactory::class.java).size)
            assertEquals(0, context.getBeanNamesForType(StringRedisTemplate::class.java).size)
            assertEquals(0, context.getBeanNamesForType(SessionRepository::class.java).size)
            assertEquals(0, context.getBeanNamesForType(SessionRepositoryFilter::class.java).size)
            assertIs<InMemoryAuthorizationService>(context.getBean(RevocableAuthorizationService::class.java))
            assertSame(UserSessionRevoker.NONE, context.getBean(UserSessionRevoker::class.java))
        }
    }

    @Test
    fun `the valkey store connects to Valkey and keeps the sessions there`() {
        start(ValkeyContainerSupport.properties()).use { context ->
            val template = context.getBean(StringRedisTemplate::class.java)
            assertEquals("PONG", template.execute { it.ping() })
            assertIs<RedisIndexedSessionRepository>(context.getBean(SessionRepository::class.java))
            assertEquals(1, context.getBeanNamesForType(SessionRepositoryFilter::class.java).size)

            val port = context.environment.getProperty("local.server.port")
            val response =
                HttpClient.newHttpClient().send(
                    HttpRequest.newBuilder(URI("http://localhost:$port/login")).build(),
                    HttpResponse.BodyHandlers.discarding(),
                )
            assertEquals(200, response.statusCode())
            val cookie = response.headers().firstValue("Set-Cookie").orElse("")
            assertTrue(cookie.startsWith("SESSION="), cookie)
            val sessionId = String(Base64.getDecoder().decode(cookie.substringAfter("=").substringBefore(";")))
            assertTrue(template.hasKey("qsp:session:sessions:$sessionId"), sessionId)
        }
    }

    @Test
    fun `the valkey store fails the startup when Valkey is unreachable`() {
        val closedPort = ServerSocket(0).use { it.localPort }

        val failure =
            assertFailsWith<Exception> {
                start(ValkeyContainerSupport.properties() + ("spring.data.redis.port" to closedPort.toString()))
                    .close()
            }

        assertTrue(failure.causes().any { it is RedisConnectionFailureException }, failure.toString())
    }

    @Test
    fun `the valkey store fails the startup when the password is wrong`() {
        val failure =
            assertFailsWith<Exception> {
                start(ValkeyContainerSupport.properties() + ("spring.data.redis.password" to "wrong")).close()
            }

        assertTrue(failure.causes().any { it.message.orEmpty().contains("WRONGPASS") }, failure.toString())
    }

    @Test
    fun `the valkey store fails the startup without a signing key`() {
        val failure =
            assertFailsWith<Exception> {
                start(ValkeyContainerSupport.properties() + ("qsp.authorization.signing-keys" to "")).close()
            }

        val message = failure.causes().map { it.message.orEmpty() }.firstOrNull { it.contains("signing-keys") }
        assertNotNull(message, failure.toString())
        assertTrue(message.contains("qsp.authorization.store=valkey"), message)
        assertTrue(message.contains("qsp.authorization.signing-keys"), message)
    }

    private fun Throwable.causes(): Sequence<Throwable> = generateSequence(this) { it.cause }

    companion object {
        val postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")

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
