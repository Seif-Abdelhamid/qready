import java.security.*;

public class Signer {
    public static void main(String[] a) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        Signature s = Signature.getInstance("SHA256withECDSA");
        MessageDigest d = MessageDigest.getInstance("SHA-1");
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-DSA-65");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
    }
}
