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
package fr.f4fez.authorizationserver.config

import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.testcontainers.containers.PostgreSQLContainer
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

@SpringBootTest
class RegisteredClientRepositoryTest {
    @Autowired
    lateinit var registeredClientRepository: RegisteredClientRepository

    @Test
    fun `registered client exposes configured post logout redirect uris`() {
        val client = registeredClientRepository.findByClientId("portal")

        assertNotNull(client)
        assertEquals(setOf("http://localhost:3000/logout-done"), client.postLogoutRedirectUris)
    }

    @Autowired
    lateinit var authorizationProperties: AuthorizationProperties

    @Test
    fun `the client id is derived from the client name and stable across repositories`() {
        val first = DefaultSecurityConfig().registeredClientRepository(authorizationProperties)
        val second = DefaultSecurityConfig().registeredClientRepository(authorizationProperties)

        val firstId = first.findByClientId("portal")!!.id
        val secondId = second.findByClientId("portal")!!.id

        assertEquals(firstId, secondId)
        assertEquals(UUID.nameUUIDFromBytes("portal".toByteArray()).toString(), firstId)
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
