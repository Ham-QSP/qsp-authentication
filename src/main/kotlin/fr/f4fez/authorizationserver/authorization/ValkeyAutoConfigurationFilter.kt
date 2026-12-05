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

import org.springframework.boot.autoconfigure.AutoConfigurationImportFilter
import org.springframework.boot.autoconfigure.AutoConfigurationMetadata
import org.springframework.context.EnvironmentAware
import org.springframework.core.env.Environment

/**
 * Keeps the Redis and Spring Session auto-configurations out unless `qsp.authorization.store` is `valkey`.
 *
 * Both starters are always on the classpath; without this filter Boot would create a Redis connection factory and
 * move the HTTP sessions to Spring Session even with the in-memory store. Registered in `META-INF/spring.factories`.
 * It filters by package so that any auto-configuration of these modules is covered, and it leaves
 * `spring.autoconfigure.exclude` to the operator.
 */
class ValkeyAutoConfigurationFilter :
    AutoConfigurationImportFilter,
    EnvironmentAware {
    private lateinit var environment: Environment

    override fun setEnvironment(environment: Environment) {
        this.environment = environment
    }

    override fun match(
        autoConfigurationClasses: Array<String?>,
        autoConfigurationMetadata: AutoConfigurationMetadata,
    ): BooleanArray {
        val valkey = environment.getProperty(STORE_PROPERTY).equals("valkey", ignoreCase = true)
        return BooleanArray(autoConfigurationClasses.size) { index ->
            val name = autoConfigurationClasses[index]
            valkey || name == null || VALKEY_ONLY_PACKAGES.none { name.startsWith(it) }
        }
    }

    companion object {
        private const val STORE_PROPERTY = "qsp.authorization.store"

        val VALKEY_ONLY_PACKAGES =
            listOf(
                "org.springframework.boot.data.redis.autoconfigure.",
                "org.springframework.boot.session.autoconfigure.",
                "org.springframework.boot.session.data.redis.autoconfigure.",
            )
    }
}
