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

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import org.slf4j.LoggerFactory
import org.springframework.core.io.ResourceLoader
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

/**
 * The RSA keys of the server. The first one signs the tokens; all of them are published and accepted for
 * verification, so a key can be rotated by adding the new one in first position and keeping the old one.
 */
class SigningKeys(
    val signing: RSAKey,
    val published: List<RSAKey>,
) {
    /** All keys: for the JWKS endpoint and the decoders. */
    fun publishedSource(): JWKSource<SecurityContext> = ImmutableJWKSet(JWKSet(published))

    /** Only the active key: the encoder fails when several keys match. */
    fun signingSource(): JWKSource<SecurityContext> = ImmutableJWKSet(JWKSet(signing))

    companion object {
        private val logger = LoggerFactory.getLogger(SigningKeys::class.java)

        const val MIN_BITS = 2048
        private const val FORMAT_HINT = "expects an unencrypted PKCS#8 RSA PEM (-----BEGIN PRIVATE KEY-----)"

        /**
         * Reads the keys at [locations]. Without any location a key is generated at startup, unless [requireKeys]:
         * then the startup fails, since each instance would sign with its own key.
         */
        fun load(
            locations: List<String>,
            resources: ResourceLoader,
            requireKeys: Boolean = false,
        ): SigningKeys {
            if (locations.isEmpty()) {
                check(!requireKeys) {
                    "qsp.authorization.signing-keys is empty: with qsp.authorization.store=valkey at least one " +
                        "signing key is required, otherwise each instance and restart signs with its own key"
                }
                logger.warn(
                    "No signing key configured (qsp.authorization.signing-keys): using a key generated at startup, " +
                        "tokens will not survive a restart",
                )
                val key = RSAKeyGenerator(MIN_BITS).keyIDFromThumbprint(true).generate()
                logger.info("Signing with key {}, publishing 1 key(s)", key.keyID)
                return SigningKeys(key, listOf(key))
            }
            val keys = locations.map { read(it, resources) }
            logger.info("Signing with key {}, publishing {} key(s)", keys.first().keyID, keys.size)
            return SigningKeys(keys.first(), keys)
        }

        private fun read(
            location: String,
            resources: ResourceLoader,
        ): RSAKey {
            val pem =
                try {
                    resources.getResource(location).inputStream.use { String(it.readAllBytes()) }
                } catch (e: IOException) {
                    // The cause is left out on purpose: it could echo parts of the key
                    throw IllegalStateException("Cannot load the signing key at '$location': ${e.javaClass.simpleName}")
                }
            val factory = KeyFactory.getInstance("RSA")
            val private =
                try {
                    val body =
                        pem
                            .replace("-----BEGIN PRIVATE KEY-----", "")
                            .replace("-----END PRIVATE KEY-----", "")
                            .replace(Regex("\\s"), "")
                    factory.generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(body)))
                } catch (e: GeneralSecurityException) {
                    throw unreadable(location, e)
                } catch (e: IllegalArgumentException) {
                    // Not Base64
                    throw unreadable(location, e)
                }
            val crt = private as? RSAPrivateCrtKey ?: throw unreadable(location, ClassCastException())
            val bits = crt.modulus.bitLength()
            if (bits < MIN_BITS) {
                throw IllegalStateException(
                    "The signing key at '$location' has $bits bits, at least $MIN_BITS are required",
                )
            }
            try {
                val public = factory.generatePublic(RSAPublicKeySpec(crt.modulus, crt.publicExponent))
                return RSAKey
                    .Builder(public as java.security.interfaces.RSAPublicKey)
                    .privateKey(private)
                    .keyIDFromThumbprint()
                    .build()
            } catch (e: GeneralSecurityException) {
                throw unreadable(location, e)
            } catch (e: JOSEException) {
                throw unreadable(location, e)
            }
        }

        /** The cause is left out on purpose: it could echo parts of the key. */
        private fun unreadable(
            location: String,
            cause: Exception,
        ) = IllegalStateException(
            "Cannot load the signing key at '$location': ${cause.javaClass.simpleName}; $FORMAT_HINT",
        )
    }
}
