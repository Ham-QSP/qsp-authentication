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

import com.sun.net.httpserver.HttpServer
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.testcontainers.containers.PostgreSQLContainer
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@SpringBootTest
class SignalingInvitationCheckerTest {
    @Autowired
    lateinit var checker: SignalingInvitationChecker

    @Autowired
    lateinit var mapper: JsonMapper

    private data class Call(
        val method: String,
        val path: String,
        val authorization: String?,
        val body: String,
    )

    @BeforeEach
    fun reset() {
        calls.clear()
        respond = { 200 to """{"valid":true,"callsign":null}""" }
    }

    @Test
    fun `a link invitation is valid without callsign, and the code travels in the body with a token`() {
        assertEquals(InvitationCheck.Valid(null), checker.check("abc-DEF_123"))

        val call = calls.single()
        assertEquals("POST", call.method)
        assertEquals("/internal/invitation/check", call.path)
        assertTrue(call.authorization!!.startsWith("Bearer ey"))
        assertEquals("abc-DEF_123", mapper.readTree(call.body).get("code").asString())
    }

    @Test
    fun `a callsign invitation carries its callsign`() {
        respond = { 200 to """{"valid":true,"callsign":"F4XYZ"}""" }

        assertEquals(InvitationCheck.Valid("F4XYZ"), checker.check("c"))
    }

    @Test
    fun `an invalid invitation is invalid`() {
        respond = { 200 to """{"valid":false,"callsign":null}""" }

        assertEquals(InvitationCheck.Invalid, checker.check("c"))
    }

    @Test
    fun `an error, a malformed answer or a blank code are invalid`() {
        respond = { 500 to "{}" }
        assertEquals(InvitationCheck.Invalid, checker.check("c"))
        respond = { 200 to "not json" }
        assertEquals(InvitationCheck.Invalid, checker.check("c"))
        respond = { 200 to """{"callsign":"F4XYZ"}""" }
        assertEquals(InvitationCheck.Invalid, checker.check("c"))
        calls.clear()
        assertEquals(InvitationCheck.Invalid, checker.check(" "))
        assertTrue(calls.isEmpty())
    }

    companion object {
        private val calls = CopyOnWriteArrayList<Call>()

        @Volatile
        private var respond: () -> Pair<Int, String> = { 200 to "{}" }

        private lateinit var signaling: HttpServer

        var postgres: PostgreSQLContainer<*> = PostgreSQLContainer("postgres:17-alpine")

        @BeforeAll
        @JvmStatic
        fun beforeAll() {
            postgres.start()
            signaling =
                HttpServer.create(InetSocketAddress("localhost", 0), 0).apply {
                    createContext("/") { exchange ->
                        val body = exchange.requestBody.readAllBytes().decodeToString()
                        calls +=
                            Call(
                                exchange.requestMethod,
                                exchange.requestURI.path,
                                exchange.requestHeaders.getFirst("Authorization"),
                                body,
                            )
                        val (status, response) = respond()
                        exchange.responseHeaders.add("Content-Type", "application/json")
                        exchange.sendResponseHeaders(status, response.toByteArray().size.toLong())
                        exchange.responseBody.use { it.write(response.toByteArray()) }
                    }
                    start()
                }
        }

        @AfterAll
        @JvmStatic
        fun afterAll() {
            signaling.stop(0)
            postgres.stop()
        }

        @DynamicPropertySource
        @JvmStatic
        fun configureProperties(registry: DynamicPropertyRegistry) {
            registry.add("spring.datasource.url", postgres::getJdbcUrl)
            registry.add("spring.datasource.username", postgres::getUsername)
            registry.add("spring.datasource.password", postgres::getPassword)
            registry.add("qsp.signaling.base-url") { "http://localhost:${signaling.address.port}" }
        }
    }
}
