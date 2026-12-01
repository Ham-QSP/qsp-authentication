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

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.util.Base64

object PemKeys {
    /** Writes a fresh PKCS#8 RSA private key in PEM format and returns its path. */
    fun writePem(
        dir: Path,
        name: String,
        bits: Int = 2048,
    ): Path {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(bits)
        val encoded =
            Base64
                .getMimeEncoder(
                    64,
                    "\n".toByteArray(),
                ).encodeToString(generator.generateKeyPair().private.encoded)
        val file = dir.resolve(name)
        Files.writeString(file, "-----BEGIN PRIVATE KEY-----\n$encoded\n-----END PRIVATE KEY-----\n")
        return file
    }
}
