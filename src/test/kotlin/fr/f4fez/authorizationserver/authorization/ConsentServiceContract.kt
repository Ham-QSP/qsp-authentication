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

import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import kotlin.test.assertEquals
import kotlin.test.assertNull

abstract class ConsentServiceContract {
    abstract fun service(): RevocableConsentService

    protected fun consent(
        clientId: String,
        user: String,
        vararg scopes: String,
    ): OAuth2AuthorizationConsent =
        OAuth2AuthorizationConsent
            .withId(clientId, user)
            .apply { scopes.forEach { scope(it) } }
            .build()

    @Test
    fun `save then findById`() {
        val service = service()
        val consent = consent("c1", "F4VFA", "openid", "profile")
        service.save(consent)
        val found = service.findById("c1", "F4VFA")
        assertEquals(consent, found)
        assertEquals(setOf("SCOPE_openid", "SCOPE_profile"), found!!.authorities.map { it.authority }.toSet())
    }

    @Test
    fun `remove`() {
        val service = service()
        val consent = consent("c1", "F4VFA", "openid")
        service.save(consent)
        service.remove(consent)
        assertNull(service.findById("c1", "F4VFA"))
    }

    @Test
    fun `findById unknown returns null`() {
        assertNull(service().findById("nobody", "F4VFA"))
    }

    @Test
    fun `saving again replaces the scopes`() {
        val service = service()
        service.save(consent("c1", "F4VFA", "openid", "profile"))
        service.save(consent("c1", "F4VFA", "openid"))
        assertEquals(
            setOf("SCOPE_openid"),
            service
                .findById("c1", "F4VFA")!!
                .authorities
                .map { it.authority }
                .toSet(),
        )
    }

    @Test
    fun `removeAllFor removes every client's consent of the user in any case and leaves others`() {
        val service = service()
        service.save(consent("c1", "F4VFA", "openid"))
        service.save(consent("c2", "f4vfa", "profile"))
        service.save(consent("c1", "F4VFB", "openid"))
        service.removeAllFor("f4Vfa")
        assertNull(service.findById("c1", "F4VFA"))
        assertNull(service.findById("c2", "f4vfa"))
        assertEquals(consent("c1", "F4VFB", "openid"), service.findById("c1", "F4VFB"))
    }
}
