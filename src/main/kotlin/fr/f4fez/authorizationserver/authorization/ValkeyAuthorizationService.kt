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
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.OAuth2Token
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import tools.jackson.core.JacksonException
import tools.jackson.databind.json.JsonMapper
import java.security.MessageDigest
import java.time.Clock
import java.time.DateTimeException
import java.time.Duration
import java.time.Instant
import java.util.HexFormat
import java.util.NoSuchElementException

/**
 * Keeps the authorizations in Valkey, so that they survive a restart and are shared by the instances.
 *
 * Keys, under [keyPrefix]:
 * - `id:<id>`: the authorization as JSON, see [AuthorizationJson];
 * - `token:<SHA-256 of a token value or of the state>`: the id, so that no token value appears in a key name;
 * - `user:<normalized username>`: the set of the ids of the user, for [revokeAllFor].
 *
 * The value and its token keys expire one minute after the last token, or after [PendingAuthorization.TTL] when the
 * authorization holds no token yet; the user set lives as long as its longest authorization. Expiry is also checked
 * against [clock] when reading. Writes and removals run as Lua scripts, so the value and its indexes change together,
 * and saving a new version of an authorization drops the token keys of the previous one.
 */
class ValkeyAuthorizationService(
    private val template: StringRedisTemplate,
    private val mapper: JsonMapper,
    private val clock: Clock,
    private val keyPrefix: String = "qsp:authz:",
) : RevocableAuthorizationService {
    private val mapType = mapper.typeFactory.constructMapType(Map::class.java, String::class.java, Any::class.java)

    override fun save(authorization: OAuth2Authorization) {
        val now = clock.instant()
        val hashes = AuthorizationTokens.lookupValues(authorization).map(::hash).distinct()
        val user = Usernames.normalize(authorization.principalName)
        val value = mapper.writeValueAsString(write(authorization, now, user, hashes))
        val ttl =
            AuthorizationTokens
                .expiresAt(authorization, now)
                ?.let { Duration.between(now, it.plus(EXPIRY_MARGIN)).toMillis().coerceAtLeast(MIN_TTL_MILLIS) }
                ?: 0
        template.execute(
            SAVE,
            listOf(idKey(authorization.id), userKey(user)),
            authorization.id,
            value,
            ttl.toString(),
            keyPrefix,
            *hashes.toTypedArray(),
        )
    }

    override fun remove(authorization: OAuth2Authorization) {
        drop(authorization.id)
    }

    override fun findById(id: String): OAuth2Authorization? {
        val json = template.opsForValue().get(idKey(id)) ?: return null
        val (authorization, savedAt) = read(id, json) ?: return null
        if (AuthorizationTokens.isExpired(authorization, savedAt, clock.instant())) {
            drop(id)
            return null
        }
        return authorization
    }

    override fun findByToken(
        token: String,
        tokenType: OAuth2TokenType?,
    ): OAuth2Authorization? {
        val id = template.opsForValue().get(tokenKey(hash(token))) ?: return null
        val authorization = findById(id) ?: return null
        val found =
            if (tokenType == null) {
                token in AuthorizationTokens.lookupValues(authorization)
            } else {
                AuthorizationTokens.matches(authorization, token, tokenType)
            }
        return authorization.takeIf { found }
    }

    override fun revokeAllFor(principalName: String) {
        template.execute(REVOKE, listOf(userKey(Usernames.normalize(principalName))), keyPrefix)
    }

    private fun drop(id: String) {
        template.execute(REMOVE, listOf(idKey(id)), id, keyPrefix)
    }

    private fun idKey(id: String) = "${keyPrefix}id:$id"

    private fun tokenKey(hash: String) = "${keyPrefix}token:$hash"

    private fun userKey(normalizedUsername: String) = "${keyPrefix}user:$normalizedUsername"

    private fun hash(value: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))

    private fun write(
        authorization: OAuth2Authorization,
        savedAt: Instant,
        user: String,
        hashes: List<String>,
    ): LinkedHashMap<String, Any?> {
        val tokens = LinkedHashMap<String, Any?>()
        authorization.getToken(OAuth2AuthorizationCode::class.java)?.let { tokens[CODE] = writeToken(it) }
        authorization.accessToken?.let { access ->
            tokens[ACCESS] =
                writeToken(access).apply {
                    this[ACCESS_TYPE] = access.token.tokenType.value
                    this[ACCESS_SCOPES] = ArrayList(access.token.scopes)
                }
        }
        authorization.refreshToken?.let { tokens[REFRESH] = writeToken(it) }
        authorization.getToken(OidcIdToken::class.java)?.let { id ->
            tokens[ID_TOKEN] = writeToken(id).apply { this[ID_CLAIMS] = plain(id.token.claims) }
        }
        return linkedMapOf(
            "id" to authorization.id,
            "registeredClientId" to authorization.registeredClientId,
            "principalName" to authorization.principalName,
            "grantType" to authorization.authorizationGrantType.value,
            "scopes" to ArrayList(authorization.authorizedScopes),
            "attributes" to plain(authorization.attributes),
            "tokens" to tokens,
            "savedAt" to savedAt.toString(),
            // Read by the Lua scripts, to unindex the previous version
            "user" to user,
            "tokenHashes" to hashes.joinToString(" "),
        )
    }

    private fun writeToken(token: OAuth2Authorization.Token<*>): LinkedHashMap<String, Any?> =
        linkedMapOf(
            "value" to token.token.tokenValue,
            "issuedAt" to token.token.issuedAt?.toString(),
            "expiresAt" to token.token.expiresAt?.toString(),
            "metadata" to plain(token.metadata),
        )

    /**
     * Copies the JDK and Kotlin collections into the plain ones the mapper allows: a claim set of one element, such
     * as the roles, is a `SingletonSet` or a Kotlin `EmptySet` that the type validator would refuse when reading.
     */
    private fun plain(value: Any?): Any? =
        when (value) {
            is Map<*, *> -> value.entries.associateTo(LinkedHashMap()) { (key, entry) -> key to plain(entry) }
            is Set<*> -> value.mapTo(LinkedHashSet(), ::plain)
            is List<*> -> value.mapTo(ArrayList(), ::plain)
            else -> value
        }

    @Suppress("UNCHECKED_CAST")
    private fun read(
        id: String,
        json: String,
    ): Pair<OAuth2Authorization, Instant>? =
        try {
            val stored = mapper.readValue<Map<String, Any?>>(json, mapType)
            val builder =
                RestoringBuilder(stored["registeredClientId"] as String)
                    .id(stored["id"] as String)
                    .principalName(stored["principalName"] as String)
                    .authorizationGrantType(AuthorizationGrantType(stored["grantType"] as String))
                    .authorizedScopes((stored["scopes"] as Collection<String>).toSet())
                    .attributes { it.putAll(stored["attributes"] as Map<String, Any>) }
            val tokens = stored["tokens"] as Map<String, Map<String, Any?>>
            tokens[CODE]?.let { stored ->
                builder.restore(stored) { value, issuedAt, expiresAt ->
                    OAuth2AuthorizationCode(value, issuedAt!!, expiresAt!!)
                }
            }
            tokens[ACCESS]?.let { stored ->
                val type =
                    listOf(OAuth2AccessToken.TokenType.BEARER, OAuth2AccessToken.TokenType.DPOP)
                        .first { it.value.equals(stored[ACCESS_TYPE] as String, ignoreCase = true) }
                val scopes = (stored[ACCESS_SCOPES] as Collection<String>).toSet()
                builder.restore(stored) { value, issuedAt, expiresAt ->
                    OAuth2AccessToken(type, value, issuedAt, expiresAt, scopes)
                }
            }
            tokens[REFRESH]?.let { builder.restore(it, ::OAuth2RefreshToken) }
            tokens[ID_TOKEN]?.let { stored ->
                val claims = stored[ID_CLAIMS] as Map<String, Any>
                builder.restore(stored) { value, issuedAt, expiresAt ->
                    OidcIdToken(value, issuedAt, expiresAt, claims)
                }
            }
            builder.build() to Instant.parse(stored["savedAt"] as String)
        } catch (e: JacksonException) {
            unreadable(id, e)
        } catch (e: ClassCastException) {
            // A field of another type than stored
            unreadable(id, e)
        } catch (e: NullPointerException) {
            // A missing field
            unreadable(id, e)
        } catch (e: DateTimeException) {
            unreadable(id, e)
        } catch (e: NoSuchElementException) {
            // An unknown access token type
            unreadable(id, e)
        } catch (e: IllegalArgumentException) {
            // A value refused by the token classes
            unreadable(id, e)
        }

    private fun unreadable(
        id: String,
        e: Exception,
    ): Pair<OAuth2Authorization, Instant>? {
        // The message is left out: it could quote the stored value, which holds token values
        logger.warn("Unreadable authorization {} in Valkey, ignored: {}", id, e.javaClass.name)
        return null
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T : OAuth2Token> OAuth2Authorization.Builder.restore(
        stored: Map<String, Any?>,
        create: (String, Instant?, Instant?) -> T,
    ) {
        val token =
            create(
                stored["value"] as String,
                (stored["issuedAt"] as String?)?.let(Instant::parse),
                (stored["expiresAt"] as String?)?.let(Instant::parse),
            )
        token(token) { it.putAll(stored["metadata"] as Map<String, Any>) }
    }

    /** Rebuilds an authorization from the stored client id, without a `RegisteredClient` at hand. */
    private class RestoringBuilder(
        registeredClientId: String,
    ) : OAuth2Authorization.Builder(registeredClientId)

    private companion object {
        private val logger = LoggerFactory.getLogger(ValkeyAuthorizationService::class.java)

        val EXPIRY_MARGIN: Duration = Duration.ofMinutes(1)
        const val MIN_TTL_MILLIS = 1000L

        const val CODE = "code"
        const val ACCESS = "access"
        const val REFRESH = "refresh"
        const val ID_TOKEN = "idToken"
        const val ACCESS_TYPE = "tokenType"
        const val ACCESS_SCOPES = "scopes"
        const val ID_CLAIMS = "claims"

        /** Drops the token keys still pointing at the id and the id from its user set, given the stored JSON. */
        const val UNINDEX = """
local function unindex(prefix, id, stored)
  local ok, doc = pcall(cjson.decode, stored)
  if not ok or type(doc) ~= 'table' then return end
  if type(doc.tokenHashes) == 'string' then
    for hash in string.gmatch(doc.tokenHashes, '%S+') do
      local key = prefix .. 'token:' .. hash
      if redis.call('GET', key) == id then redis.call('DEL', key) end
    end
  end
  if type(doc.user) == 'string' then redis.call('SREM', prefix .. 'user:' .. doc.user, id) end
end
"""

        /**
         * KEYS: id key, user key. ARGV: id, value, TTL in ms (0: none), prefix, token hashes.
         * The user set keeps the longest TTL of its authorizations.
         */
        val SAVE: RedisScript<Long> =
            DefaultRedisScript(
                UNINDEX +
                    """
local id, value, ttl, prefix = ARGV[1], ARGV[2], tonumber(ARGV[3]), ARGV[4]
local previous = redis.call('GET', KEYS[1])
if previous then unindex(prefix, id, previous) end
local function set(key, content)
  if ttl > 0 then redis.call('SET', key, content, 'PX', ttl) else redis.call('SET', key, content) end
end
set(KEYS[1], value)
for i = 5, #ARGV do set(prefix .. 'token:' .. ARGV[i], id) end
-- Ids whose value expired on its own are dropped here: nothing else would remove them
for _, member in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  if redis.call('EXISTS', prefix .. 'id:' .. member) == 0 then redis.call('SREM', KEYS[2], member) end
end
local existed = redis.call('EXISTS', KEYS[2]) == 1
redis.call('SADD', KEYS[2], id)
if ttl == 0 then
  redis.call('PERSIST', KEYS[2])
elseif not existed then
  redis.call('PEXPIRE', KEYS[2], ttl)
else
  local current = redis.call('PTTL', KEYS[2])
  if current >= 0 and current < ttl then redis.call('PEXPIRE', KEYS[2], ttl) end
end
return 1
""",
                Long::class.java,
            )

        /** KEYS: id key. ARGV: id, prefix. */
        val REMOVE: RedisScript<Long> =
            DefaultRedisScript(
                UNINDEX +
                    """
local stored = redis.call('GET', KEYS[1])
if stored then unindex(ARGV[2], ARGV[1], stored) end
return redis.call('DEL', KEYS[1])
""",
                Long::class.java,
            )

        /** KEYS: user key. ARGV: prefix. */
        val REVOKE: RedisScript<Long> =
            DefaultRedisScript(
                UNINDEX +
                    """
local prefix = ARGV[1]
local ids = redis.call('SMEMBERS', KEYS[1])
for _, id in ipairs(ids) do
  local key = prefix .. 'id:' .. id
  local stored = redis.call('GET', key)
  if stored then unindex(prefix, id, stored) end
  redis.call('DEL', key)
end
redis.call('DEL', KEYS[1])
return #ids
""",
                Long::class.java,
            )
    }
}
