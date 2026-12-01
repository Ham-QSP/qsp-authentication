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

package fr.f4fez.authorizationserver

import fr.f4fez.authorizationserver.authorization.PemKeys
import org.springframework.test.context.DynamicPropertyRegistry
import org.testcontainers.containers.GenericContainer
import java.nio.file.Files

/**
 * A Valkey container shared by the whole test JVM, started on first use and stopped by Testcontainers at exit.
 *
 * In a Spring test, call [register] from a `@DynamicPropertySource` method to select the Valkey store.
 */
object ValkeyContainerSupport {
    const val PASSWORD = "test"
    private const val PORT = 6379

    val container: GenericContainer<*> by lazy {
        GenericContainer("valkey/valkey:9-alpine")
            .withCommand("valkey-server", "--requirepass", PASSWORD)
            .withExposedPorts(PORT)
            .apply { start() }
    }

    val host: String get() = container.host

    val port: Int get() = container.getMappedPort(PORT)

    /** One signing key per JVM, so that the Valkey store (which requires a key) starts; a test may override it. */
    val signingKey: String by lazy {
        PemKeys.writePem(Files.createTempDirectory("valkey-signing-key"), "key.pem").toUri().toString()
    }

    /** The properties selecting the Valkey store on this container. */
    fun properties(): Map<String, String> =
        mapOf(
            "qsp.authorization.store" to "valkey",
            "spring.data.redis.host" to host,
            "spring.data.redis.port" to port.toString(),
            "spring.data.redis.password" to PASSWORD,
            "qsp.authorization.signing-keys" to signingKey,
        )

    fun register(registry: DynamicPropertyRegistry) {
        properties().forEach { (name, value) -> registry.add(name) { value } }
    }
}
