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

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.InitializingBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.env.Environment
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.session.FindByIndexNameSessionRepository
import org.springframework.session.IndexResolver
import org.springframework.session.Session
import org.springframework.session.data.redis.config.annotation.web.http.EnableRedisIndexedHttpSession
import java.time.Clock

/**
 * Selects where the authorization state lives, from `qsp.authorization.store`.
 *
 * The Redis and Spring Session auto-configurations only run with the Valkey store, see
 * [ValkeyAutoConfigurationFilter]; the connection itself uses the standard `spring.data.redis.*` properties.
 */
@Configuration
class AuthorizationStateConfiguration {
    @Configuration
    @ConditionalOnProperty(name = [STORE_PROPERTY], havingValue = "memory", matchIfMissing = true)
    class Memory {
        @Bean
        fun authorizationService(clock: Clock): RevocableAuthorizationService = InMemoryAuthorizationService(clock)

        @Bean
        fun authorizationConsentService(): RevocableConsentService = InMemoryConsentService()

        @Bean
        fun userSessionRevoker(): UserSessionRevoker = UserSessionRevoker.NONE

        @Bean
        fun ignoredRedisSettingsWarning(environment: Environment) =
            InitializingBean {
                val ignored = REDIS_PROPERTIES.filter { environment.containsProperty(it) }
                if (ignored.isNotEmpty()) {
                    LoggerFactory.getLogger(AuthorizationStateConfiguration::class.java).warn(
                        "Redis settings are ignored because $STORE_PROPERTY is not valkey: {}",
                        ignored.joinToString(),
                    )
                }
            }
    }

    /**
     * Spring Session's indexed repository rather than Boot's default one: only the indexed repository can find the
     * sessions of a user. The session attributes keep Spring Session's JDK serialization: the application stores
     * Spring Security types (security context, saved request, CSRF token, last login exception) that are all
     * `Serializable`, while a JSON serializer would need an allowlist entry for each of them.
     */
    @Configuration
    @ConditionalOnProperty(name = [STORE_PROPERTY], havingValue = "valkey")
    @EnableRedisIndexedHttpSession(redisNamespace = SESSION_NAMESPACE)
    class Valkey {
        @Bean
        fun valkeyConnectionCheck(template: StringRedisTemplate) = ValkeyConnectionCheck(template)

        @Bean
        fun authorizationService(
            template: StringRedisTemplate,
            clock: Clock,
        ): RevocableAuthorizationService = ValkeyAuthorizationService(template, AuthorizationJson.mapper(), clock)

        @Bean
        fun authorizationConsentService(template: StringRedisTemplate): RevocableConsentService =
            ValkeyConsentService(template, AuthorizationJson.mapper())

        @Bean
        fun sessionIndexResolver(): IndexResolver<Session> = NormalizedPrincipalNameIndexResolver()

        @Bean
        fun userSessionRevoker(sessions: FindByIndexNameSessionRepository<out Session>): UserSessionRevoker =
            ValkeyUserSessionRevoker(sessions)
    }

    companion object {
        const val STORE_PROPERTY = "qsp.authorization.store"

        private val REDIS_PROPERTIES =
            listOf("spring.data.redis.host", "spring.data.redis.port", "spring.data.redis.password")

        /** The prefix of the session keys in Valkey. */
        const val SESSION_NAMESPACE = "qsp:session"
    }
}

/** Fails the startup when Valkey does not answer a PING, rather than at the first login. */
class ValkeyConnectionCheck(
    private val template: StringRedisTemplate,
) : InitializingBean {
    override fun afterPropertiesSet() {
        val reply = template.execute { it.ping() }
        check(reply == "PONG") { "Valkey answered $reply to PING" }
    }
}
