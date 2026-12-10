import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;

final class KemPeer {
    public static void main(String[] args) throws Exception {
        Path key = Path.of(args[1]);
        Path ciphertext = Path.of(args[2]);
        Path secret = Path.of(args[3]);
        switch (args[0]) {
            case "encapsulate" -> {
                var publicKey = PublicKeyFactory.createKey(Files.readAllBytes(key));
                SecretWithEncapsulation result = new MLKEMGenerator(new SecureRandom()).generateEncapsulated(publicKey);
                try {
                    Files.write(ciphertext, result.getEncapsulation());
                    Files.write(secret, result.getSecret());
                } finally {
                    result.destroy();
                }
            }
            case "decapsulate" -> {
                var privateKey = (MLKEMPrivateKeyParameters) PrivateKeyFactory.createKey(Files.readAllBytes(key));
                try {
                    Files.write(secret, new MLKEMExtractor(privateKey).extractSecret(Files.readAllBytes(ciphertext)));
                } finally {
                    privateKey.destroy();
                }
            }
            default -> throw new IllegalArgumentException("Expected encapsulate or decapsulate");
        }
    }
}
