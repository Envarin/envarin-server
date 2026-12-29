package io.envarin.server;

import java.nio.ByteBuffer;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

/** Restricted RSASSA/SHA-256 AK, one SHA-256 PCR bank, TPM 2.0 TPMS_ATTEST. */
final class TpmQuote {
    static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException();
    }

    static byte[] binary(String text) {
        var bytes = Base64.getDecoder().decode(text);
        require(Base64.getEncoder().encodeToString(bytes).equals(text));
        return bytes;
    }

    static PublicKey key(String encoded) throws GeneralSecurityException {
        var der = binary(encoded);
        var key = (RSAPublicKey)KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        require(key.getModulus().bitLength() >= 2048 && key.getModulus().bitLength() <= 4096
                && MessageDigest.isEqual(der, key.getEncoded()));
        return key;
    }

    static int selection(String pcrs) {
        int mask = 0, last = -1;
        for (String part : pcrs.split(",", -1)) {
            int n = Integer.parseInt(part);
            require(n > last && n < 24 && Integer.toString(n).equals(part));
            mask |= 1 << n;
            last = n;
        }
        return mask;
    }

    private static byte[] field(ByteBuffer buffer, int limit) {
        int n = Short.toUnsignedInt(buffer.getShort());
        require(n <= limit);
        byte[] data = new byte[n];
        buffer.get(data);
        return data;
    }

    // Only a valid, correctly scoped quote may produce a measurement mismatch.
    static boolean matches(PublicKey ak, String nonce, String pcrs, String expected,
                           byte[] message, byte[] signature) throws GeneralSecurityException {
        return expected.equals(measurement(ak,nonce,pcrs,message,signature));
    }

    static String measurement(PublicKey ak, String nonce, String pcrs,
                              byte[] message, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(ak);
        verifier.update(message);
        require(verifier.verify(signature));
        var b = ByteBuffer.wrap(message);
        require(b.getInt() == 0xff544347 && b.getShort() == (short)0x8018);
        require(field(b, 68).length > 0);
        require(MessageDigest.isEqual(field(b, 32), HexFormat.of().parseHex(nonce)));
        b.getLong(); b.getInt(); b.getInt(); // clock, resets and restarts
        require(b.get() == 1); // safe clock
        b.getLong(); // firmware
        require(b.getInt() == 1 && b.getShort() == 0x000b && b.get() == 3);
        int mask = (b.get() & 255) | ((b.get() & 255) << 8) | ((b.get() & 255) << 16);
        require(mask == selection(pcrs));
        var digest = field(b, 32);
        require(!b.hasRemaining() && digest.length == 32);
        return HexFormat.of().formatHex(digest);
    }
}
