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

import fr.f4fez.authorizationserver.ValkeyContainerSupport
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.data.redis.connection.RedisPassword
import org.springframework.data.redis.connection.RedisStandaloneConfiguration
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory
import org.springframework.data.redis.core.StringRedisTemplate
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ValkeyConsentServiceTest : ConsentServiceContract() {
    override fun service(): RevocableConsentService = ValkeyConsentService(template, AuthorizationJson.mapper(), PREFIX)

    @BeforeEach
    fun flush() {
        template.keys("test:consent*").takeIf { it.isNotEmpty() }?.let { template.delete(it) }
    }

    @Test
    fun `a consent survives a restart`() {
        service().save(consent("c1", "F4VFA", "openid", "profile"))
        val restarted = service()
        assertEquals(consent("c1", "F4VFA", "openid", "profile"), restarted.findById("c1", "F4VFA"))
    }

    @Test
    fun `the consent is keyed by client and normalized user, does not expire, and is emptied by remove`() {
        val service = service()
        val consent = consent("c1", "f4vfa", "openid")
        service.save(consent)
        assertEquals(setOf("${PREFIX}c1:F4VFA"), template.keys("$PREFIX*"))
        assertEquals(-1L, template.getExpire("${PREFIX}c1:F4VFA", TimeUnit.SECONDS))
        assertEquals(setOf("c1"), template.opsForSet().members("test:consent-users:F4VFA"))
        service.remove(consent)
        assertTrue(template.keys("test:consent*").isEmpty())
    }

    companion object {
        private const val PREFIX = "test:consent:"

        val template: StringRedisTemplate by lazy {
            val configuration =
                RedisStandaloneConfiguration(ValkeyContainerSupport.host, ValkeyContainerSupport.port).apply {
                    password = RedisPassword.of(ValkeyContainerSupport.PASSWORD)
                }
            val factory = LettuceConnectionFactory(configuration).apply { afterPropertiesSet() }
            factory.start()
            StringRedisTemplate(factory)
        }
    }
}
