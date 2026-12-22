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
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.jwt.JwtException
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.net.ServerSocket
import kotlin.test.assertEquals

/** The failure paths of the signaling client, without Spring: a stub server and a stubbed token issuer. */
class SignalingInvitationCheckerFailureTest {
    private var server: HttpServer? = null

    @AfterEach
    fun stop() {
        server?.stop(0)
    }

    private fun checkerFor(
        baseUrl: String,
        issuer: InternalTokenIssuer =
            mock(
                InternalTokenIssuer::class.java,
            ).also { `when`(it.issue()).thenReturn("tok") },
    ): SignalingInvitationChecker {
        val properties = SignalingProperties().apply { this.baseUrl = baseUrl }
        return SignalingInvitationChecker(issuer, properties, JsonMapper.builder().build())
    }

    private fun answering(
        status: Int,
        body: String,
    ): SignalingInvitationChecker {
        server =
            HttpServer.create(InetSocketAddress("localhost", 0), 0).apply {
                createContext("/") { exchange ->
                    exchange.requestBody.readAllBytes()
                    val bytes = body.toByteArray()
                    exchange.responseHeaders.add("Content-Type", "application/json")
                    exchange.sendResponseHeaders(status, bytes.size.toLong())
                    exchange.responseBody.use { it.write(bytes) }
                }
                start()
            }
        return checkerFor("http://localhost:${server!!.address.port}")
    }

    @Test
    fun `a valid answer whose valid flag is not a boolean is invalid`() {
        assertEquals(InvitationCheck.Invalid, answering(200, """{"valid":"true"}""").check("c"))
    }

    @Test
    fun `a client error answer is invalid even with a valid body`() {
        assertEquals(InvitationCheck.Invalid, answering(404, """{"valid":true}""").check("c"))
    }

    @Test
    fun `a callsign that is not a string is ignored`() {
        assertEquals(InvitationCheck.Valid(null), answering(200, """{"valid":true,"callsign":123}""").check("c"))
    }

    @Test
    fun `a blank callsign is ignored`() {
        assertEquals(InvitationCheck.Valid(null), answering(200, """{"valid":true,"callsign":"  "}""").check("c"))
    }

    @Test
    fun `a failure to issue the token is invalid`() {
        val issuer = mock(InternalTokenIssuer::class.java)
        `when`(issuer.issue()).thenThrow(JwtException("no key"))

        assertEquals(InvitationCheck.Invalid, checkerFor("http://localhost:1", issuer).check("c"))
    }

    @Test
    fun `an unreachable signaling is invalid`() {
        val port = ServerSocket(0).use { it.localPort }

        assertEquals(InvitationCheck.Invalid, checkerFor("http://localhost:$port").check("c"))
    }
}
