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

import org.springframework.security.jackson.SecurityJacksonModules
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator

/** The JSON mapper of the stored authorizations. */
object AuthorizationJson {
    /**
     * Built as the stock `JdbcOAuth2AuthorizationService` builds its Jackson 3 mapper: Spring Security's modules,
     * which include `OAuth2AuthorizationServerJacksonModule`, with default typing restricted to the types each
     * module allows (the saved `UsernamePasswordAuthenticationToken`, its `User`, `FactorGrantedAuthority` and
     * `WebAuthenticationDetails`, the `OAuth2AuthorizationRequest`, `Instant`, `URL` and the JDK collections).
     */
    fun mapper(): JsonMapper {
        val modules =
            SecurityJacksonModules.getModules(
                AuthorizationJson::class.java.classLoader,
                BasicPolymorphicTypeValidator.builder(),
            )
        return JsonMapper.builder().addModules(modules).build()
    }
}
