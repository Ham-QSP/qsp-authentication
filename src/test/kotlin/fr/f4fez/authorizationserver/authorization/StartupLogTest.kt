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
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.testcontainers.containers.PostgreSQLContainer
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@ExtendWith(OutputCaptureExtension::class)
class StartupLogTest {
    private fun start(vararg properties: Pair<String, String>) =
        SpringApplicationBuilder(AuthenticationApplication::class.java)
            .run(
                *(
                    listOf(
                        "server.port" to "0",
                        "spring.datasource.url" to postgres.jdbcUrl,
                        "spring.datasource.username" to postgres.username,
                        "spring.datasource.password" to postgres.password,
                    ) + properties
                ).map { (n, v) -> "--$n=$v" }.toTypedArray(),
            )

    private fun CapturedOutput.count(text: String) = out.lines().count { it.contains(text) }

    @Test
    fun `redis settings with the memory store are reported once as ignored`(output: CapturedOutput) {
        start("spring.data.redis.host" to "valkey.example", "spring.data.redis.password" to "hunter2").close()

        assertEquals(1, output.count("Redis settings are ignored"), output.out)
        assertTrue(output.out.contains("qsp.authorization.store"))
        assertFalse(output.out.contains("hunter2"))
    }

    @Test
    fun `no warning without redis settings in memory mode`(output: CapturedOutput) {
        start().close()

        assertEquals(0, output.count("Redis settings are ignored"), output.out)
    }

    @Test
    fun `the active signing key id is logged`(output: CapturedOutput) {
        val kid = start().use { it.getBean(SigningKeys::class.java).signing.keyID }

        assertEquals(1, output.count("Signing with key $kid, publishing 1 key(s)"), output.out)
    }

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
