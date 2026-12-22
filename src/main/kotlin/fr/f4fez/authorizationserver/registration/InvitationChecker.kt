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

import org.slf4j.LoggerFactory
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import tools.jackson.core.JacksonException
import tools.jackson.databind.json.JsonMapper
import java.net.http.HttpClient
import java.time.Duration

sealed interface InvitationCheck {
    /** The invitation can be used; [callsign] is the callsign it imposes, null when it imposes none. */
    data class Valid(
        val callsign: String?,
    ) : InvitationCheck

    /** Unknown, expired, used or revoked invitation, or one that could not be checked. */
    data object Invalid : InvitationCheck
}

/** Asks the signaling service whether an invitation code is usable. */
interface InvitationChecker {
    fun check(code: String): InvitationCheck
}

/**
 * Signaling is unreachable, answers an error or answers nonsense: the invitation is then treated as invalid.
 * The code is a credential and is never logged.
 */
@Component
class SignalingInvitationChecker(
    private val tokenIssuer: InternalTokenIssuer,
    properties: SignalingProperties,
    private val mapper: JsonMapper,
) : InvitationChecker {
    private val logger = LoggerFactory.getLogger(SignalingInvitationChecker::class.java)

    private val client =
        RestClient
            .builder()
            .baseUrl(properties.baseUrl)
            .requestFactory(
                JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(TIMEOUT).build()).apply {
                    setReadTimeout(TIMEOUT)
                },
            ).build()

    override fun check(code: String): InvitationCheck {
        if (code.isBlank()) {
            return InvitationCheck.Invalid
        }
        return try {
            val (status, body) =
                client
                    .post()
                    .uri("/internal/invitation/check")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer ${tokenIssuer.issue()}")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(mapper.writeValueAsString(mapOf("code" to code)))
                    .exchange { _, response ->
                        response.statusCode.value() to response.body.readAllBytes().decodeToString()
                    }
            if (status !in 200..299) {
                logger.warn("Invitation could not be checked: signaling answered {}", status)
                return InvitationCheck.Invalid
            }
            parse(body)
        } catch (e: RestClientException) {
            failed(e)
        } catch (e: JacksonException) {
            failed(e)
        } catch (e: JwtException) {
            failed(e)
        }
    }

    private fun parse(body: String): InvitationCheck {
        val node = mapper.readTree(body)
        val valid = node.get("valid")
        if (valid == null || !valid.isBoolean) {
            logger.warn("Invitation could not be checked: malformed answer from signaling")
            return InvitationCheck.Invalid
        }
        if (!valid.asBoolean()) {
            return InvitationCheck.Invalid
        }
        val callsign =
            node
                .get("callsign")
                ?.takeIf { it.isString }
                ?.asString()
                ?.takeIf { it.isNotBlank() }
        return InvitationCheck.Valid(callsign)
    }

    private fun failed(e: Exception): InvitationCheck {
        // Only the type: the message of a client error could quote the request
        logger.warn("Invitation could not be checked: {}", e.javaClass.simpleName)
        return InvitationCheck.Invalid
    }

    private companion object {
        val TIMEOUT: Duration = Duration.ofSeconds(5)
    }
}
