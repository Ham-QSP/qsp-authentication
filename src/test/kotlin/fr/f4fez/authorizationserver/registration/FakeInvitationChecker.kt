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
package fr.f4fez.authorizationserver.registration

import org.springframework.context.annotation.Primary
import org.springframework.stereotype.Component
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/** Replaces the call to signaling in every Spring test: only the codes declared here are valid. */
@Primary
@Component
class FakeInvitationChecker : InvitationChecker {
    private val checks = ConcurrentHashMap<String, InvitationCheck>()
    val calls = CopyOnWriteArrayList<String>()

    fun accept(
        code: String,
        callsign: String? = null,
    ) {
        checks[code] = InvitationCheck.Valid(callsign)
    }

    fun revoke(code: String) {
        checks.remove(code)
    }

    fun reset() {
        checks.clear()
        calls.clear()
    }

    override fun check(code: String): InvitationCheck {
        calls += code
        return checks[code] ?: InvitationCheck.Invalid
    }
}
