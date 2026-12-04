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

import fr.f4fez.authorizationserver.user.Usernames
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.data.redis.core.script.RedisScript
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import tools.jackson.core.JacksonException
import tools.jackson.databind.json.JsonMapper

/**
 * Keeps the consents in Valkey, without expiry.
 *
 * Keys: `<keyPrefix><registeredClientId>:<normalized username>` holds the consent as JSON (the authorities only);
 * `<users prefix><normalized username>` is the set of the client ids of the user, for [removeAllFor]. The two
 * prefixes differ (`qsp:consent:` and `qsp:consent-users:`) so that no client id can make them collide. The entry and
 * the set change together, in Lua scripts.
 */
class ValkeyConsentService(
    private val template: StringRedisTemplate,
    private val mapper: JsonMapper,
    private val keyPrefix: String = "qsp:consent:",
) : RevocableConsentService {
    private val usersPrefix = keyPrefix.removeSuffix(":") + "-users:"

    override fun save(authorizationConsent: OAuth2AuthorizationConsent) {
        val authorities = authorizationConsent.authorities.mapTo(ArrayList()) { it.authority }
        template.execute(
            SAVE,
            listOf(
                entryKey(authorizationConsent.registeredClientId, authorizationConsent.principalName),
                usersKey(authorizationConsent.principalName),
            ),
            authorizationConsent.registeredClientId,
            mapper.writeValueAsString(authorities),
        )
    }

    override fun remove(authorizationConsent: OAuth2AuthorizationConsent) {
        template.execute(
            REMOVE,
            listOf(
                entryKey(authorizationConsent.registeredClientId, authorizationConsent.principalName),
                usersKey(authorizationConsent.principalName),
            ),
            authorizationConsent.registeredClientId,
        )
    }

    override fun findById(
        registeredClientId: String,
        principalName: String,
    ): OAuth2AuthorizationConsent? {
        val json = template.opsForValue().get(entryKey(registeredClientId, principalName)) ?: return null
        return try {
            val builder = OAuth2AuthorizationConsent.withId(registeredClientId, principalName)
            mapper.readValue(json, List::class.java).forEach { builder.authority(SimpleGrantedAuthority(it as String)) }
            builder.build()
        } catch (e: JacksonException) {
            unreadable(registeredClientId, e)
        } catch (e: ClassCastException) {
            // An authority that is not a string
            unreadable(registeredClientId, e)
        } catch (e: IllegalArgumentException) {
            // An empty authority
            unreadable(registeredClientId, e)
        }
    }

    override fun removeAllFor(principalName: String) {
        template.execute(REMOVE_ALL, listOf(usersKey(principalName)), keyPrefix, Usernames.normalize(principalName))
    }

    private fun unreadable(
        registeredClientId: String,
        e: Exception,
    ): OAuth2AuthorizationConsent? {
        logger.warn("Unreadable consent of client {} in Valkey, ignored: {}", registeredClientId, e.javaClass.name)
        return null
    }

    private fun entryKey(
        registeredClientId: String,
        principalName: String,
    ) = "$keyPrefix$registeredClientId:${Usernames.normalize(principalName)}"

    private fun usersKey(principalName: String) = "$usersPrefix${Usernames.normalize(principalName)}"

    private companion object {
        private val logger = LoggerFactory.getLogger(ValkeyConsentService::class.java)

        /** KEYS: entry key, user set. ARGV: client id, value. */
        val SAVE: RedisScript<Long> =
            DefaultRedisScript(
                """
redis.call('SET', KEYS[1], ARGV[2])
return redis.call('SADD', KEYS[2], ARGV[1])
""",
                Long::class.java,
            )

        /** KEYS: entry key, user set. ARGV: client id. */
        val REMOVE: RedisScript<Long> =
            DefaultRedisScript(
                """
redis.call('SREM', KEYS[2], ARGV[1])
return redis.call('DEL', KEYS[1])
""",
                Long::class.java,
            )

        /** KEYS: user set. ARGV: entry key prefix, normalized username. */
        val REMOVE_ALL: RedisScript<Long> =
            DefaultRedisScript(
                """
local ids = redis.call('SMEMBERS', KEYS[1])
for _, id in ipairs(ids) do redis.call('DEL', ARGV[1] .. id .. ':' .. ARGV[2]) end
redis.call('DEL', KEYS[1])
return #ids
""",
                Long::class.java,
            )
    }
}
