package io.envarin.server;

import java.nio.ByteBuffer;
import java.security.*;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class TpmQuoteTest {
    private static final String NONCE = "11".repeat(32);
    private static final String BASELINE = "00".repeat(32);

    private byte[] message() {
        var b = ByteBuffer.allocate(256);
        b.putInt(0xff544347).putShort((short)0x8018);
        b.putShort((short)34).putShort((short)11).put(new byte[32]);
        b.putShort((short)32).put(java.util.HexFormat.of().parseHex(NONCE));
        b.putLong(1).putInt(0).putInt(0).put((byte)1).putLong(0);
        b.putInt(1).putShort((short)11).put((byte)3).put((byte)128).putShort((short)0);
        b.putShort((short)32).put(new byte[32]);
        return java.util.Arrays.copyOf(b.array(),b.position());
    }

    private byte[] sign(KeyPair key, byte[] raw) throws Exception {
        var signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key.getPrivate());
        signer.update(raw);
        return signer.sign();
    }

    @Test void onlyAuthenticatedDriftSuspends() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair = generator.generateKeyPair();
        var key = TpmQuote.key(Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
        var raw = message();
        var sig = sign(pair,raw);
        assertTrue(TpmQuote.matches(key,NONCE,"7",BASELINE,raw,sig));
        assertFalse(TpmQuote.matches(key,NONCE,"7","ff".repeat(32),raw,sig));
        assertThrows(IllegalArgumentException.class,()->TpmQuote.matches(key,BASELINE,"7",BASELINE,raw,sig));
        assertThrows(IllegalArgumentException.class,()->TpmQuote.matches(key,NONCE,"6",BASELINE,raw,sig));
        var extra = java.util.Arrays.copyOf(raw,raw.length+1);
        assertThrows(IllegalArgumentException.class,()->TpmQuote.matches(key,NONCE,"7",BASELINE,extra,sign(pair,extra)));
        raw[raw.length-1] ^= 1;
        assertThrows(IllegalArgumentException.class,()->TpmQuote.matches(key,NONCE,"7",BASELINE,raw,sig));
    }

    @Test void correctlySignedButInvalidMetadataIsDenied() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair = generator.generateKeyPair();
        // Mutate magic, type, clock safety flag, bank count, bank algorithm and mask length.
        for (int position : new int[]{0,5,92,104,106,107}) {
            var raw = message();
            raw[position] ^= 1;
            var signature = sign(pair, raw);
            assertThrows(IllegalArgumentException.class, () ->
                TpmQuote.matches(pair.getPublic(), NONCE, "7", BASELINE, raw, signature));
        }
    }

    @Test void selectionIsCanonical() {
        assertEquals(129,TpmQuote.selection("0,7"));
        for (String p : new String[]{"7,7","7,0","24","01","","0,","-1"})
            assertThrows(IllegalArgumentException.class,()->TpmQuote.selection(p));
    }
}
