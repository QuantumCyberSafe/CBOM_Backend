package com.acme.payments;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;

public class LegacyCrypto {

    public byte[] encryptCardData(byte[] key, byte[] pan) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        return cipher.doFinal(pan);
    }

    public byte[] encryptModern(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        return cipher.doFinal(data);
    }

    public byte[] fingerprint(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(data);
    }

    public void generateSigningKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        kpg.generateKeyPair();
    }

    public Signature verifier() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    public SSLContext partnerContext() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    public long sessionToken() {
        Random rnd = new Random(); long token = rnd.nextLong();
        return token;
    }
}
