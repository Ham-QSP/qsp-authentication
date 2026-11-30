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

import com.nimbusds.jose.jwk.JWKMatcher
import com.nimbusds.jose.jwk.JWKSelector
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.springframework.core.io.DefaultResourceLoader
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SigningKeysTest {
    @TempDir
    lateinit var dir: Path

    private val resources = DefaultResourceLoader()

    private fun load(vararg files: Path) = SigningKeys.load(files.map { it.toUri().toString() }, resources)

    @Test
    fun `the first key signs and all keys are published`() {
        val first = PemKeys.writePem(dir, "first.pem")
        val second = PemKeys.writePem(dir, "second.pem")

        val keys = load(first, second)

        assertEquals(2, keys.published.size)
        assertEquals(keys.published.first(), keys.signing)
    }

    @Test
    fun `the kid is stable for a file and differs between files`() {
        val first = PemKeys.writePem(dir, "first.pem")
        val second = PemKeys.writePem(dir, "second.pem")

        assertEquals(load(first).signing.keyID, load(first).signing.keyID)
        assertNotEquals(load(first).signing.keyID, load(second).signing.keyID)
    }

    @Test
    fun `no location gives one ephemeral key`() {
        val keys = SigningKeys.load(emptyList(), resources)

        assertEquals(1, keys.published.size)
        assertEquals(keys.signing, keys.published.single())
    }

    @Test
    fun `a malformed key is rejected naming the location but not the content`() {
        val file = dir.resolve("bad.pem")
        Files.writeString(file, "super-secret-garbage")

        val error = assertFailsWith<IllegalStateException> { load(file) }

        assertTrue(error.message!!.contains(file.toUri().toString()))
        assertFalse(error.message!!.contains("super-secret-garbage"))
    }

    @Test
    fun `a missing file is rejected naming the location`() {
        val file = dir.resolve("missing.pem")

        val error = assertFailsWith<IllegalStateException> { load(file) }

        assertTrue(error.message!!.contains(file.toUri().toString()))
    }

    @Test
    fun `the signing source selects one key while the published source selects all`() {
        val keys = load(PemKeys.writePem(dir, "first.pem"), PemKeys.writePem(dir, "second.pem"))
        val rsaSelector = JWKSelector(JWKMatcher.Builder().build())

        assertEquals(1, keys.signingSource().get(rsaSelector, null).size)
        assertEquals(2, keys.publishedSource().get(rsaSelector, null).size)
    }
}
