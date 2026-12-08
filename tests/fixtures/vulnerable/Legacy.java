// Test fixture: deliberately weak / quantum-vulnerable crypto.
import java.security.*;
import javax.crypto.*;

class Legacy {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("AES");
        Signature s = Signature.getInstance("SHA1withRSA");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    }
}
