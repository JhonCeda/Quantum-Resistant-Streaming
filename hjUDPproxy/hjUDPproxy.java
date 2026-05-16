/* hjUDPproxy - UDP streaming proxy with optional PQ-SHP handshake */

import java.io.FileInputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.security.MessageDigest;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

class hjUDPproxy {
    static byte[] derivedKey = null;
    static byte[] derivedHmacKey = null;
    static String selectedCiphersuite = "AES/CTR/NoPadding";
    private static final byte DATA_FRAME = 0x01;

    public static void main(String[] args) throws Exception {
        // Load mode from server config
        String mode = "RTSSP"; // default
        String movieName = "movies/cars.dat"; // default

        try {
            String serverConfig = "../hjStreamServer/Cryptoconfig.conf";
            if (Files.exists(Paths.get(serverConfig))) {
                Properties serverProps = new Properties();
                serverProps.load(new FileInputStream(serverConfig));
                mode = serverProps.getProperty("mode", "RTSSP");
            }
        } catch (Exception e) {
            System.out.println("[PROXY] Could not read server config, defaulting to RTSSP");
        }

        // Get movie name from command line argument or use default
        if (args.length > 0) {
            movieName = args[0];
        }

        System.out.println("[PROXY] Mode: " + mode);
        System.out.println("[PROXY] Movie: " + movieName);

        // Perform appropriate handshake based on mode
        if ("RTSSP-SHP".equalsIgnoreCase(mode)) {
            performPQSHPHandshake(movieName);
        }

        // Then proceed with UDP forwarding
        performForwarding();
    }

    static void performPQSHPHandshake(String movieName) throws Exception {
        System.out.println("[PROXY] Performing PQ-SHP handshake with Kyber/Dilithium...");

        // Load proxy config from file
        Properties proxyProps = new Properties();
        try {
            proxyProps.load(new FileInputStream("config-shp.properties"));
        } catch (Exception e) {
            System.out.println("[PROXY] Warning: Could not load config-shp.properties, using defaults");
        }

        String keystorePath = proxyProps.getProperty("proxy.keystore.path", "proxy.jks");
        String keystorePassword = proxyProps.getProperty("proxy.keystore.password", "proxypass");
        String truststorePath = proxyProps.getProperty("proxy.truststore.path", "../pq-shp/keys/proxy-truststore.jks");
        String truststorePassword = proxyProps.getProperty("proxy.truststore.password", "proxypass");
        String keystoreAlias = proxyProps.getProperty("proxy.keystore.alias", "pq-shp-proxy");
        String keystoreKeypass = proxyProps.getProperty("proxy.keystore.keypass", "proxykey");

        // Initialize PQSHPClient with proxy credentials
        PQSHPClient pqshpClient = new PQSHPClient(
                keystorePath,
                keystorePassword,
                truststorePath,
                truststorePassword,
                keystoreAlias,
                keystoreKeypass
        );

        String[] ciphersuites = { "AES/CTR/NoPadding", "AES/GCM/NoPadding" };

        try {
            pqshpClient.performHandshake("localhost", 8888, movieName, ciphersuites);

            System.out.println("[PROXY] ✓ PQ-SHP handshake successful!");
            derivedKey = pqshpClient.getDerivedKey();
            derivedHmacKey = pqshpClient.getDerivedHmacKey();
            selectedCiphersuite = pqshpClient.getSelectedCiphersuite();
            
            System.out.println("[PROXY] Derived cipher key: " + derivedKey.length + " bytes (from Kyber KEM)");
            System.out.println("[PROXY] Derived HMAC key: " + derivedHmacKey.length + " bytes");
            System.out.println("[PROXY] Selected ciphersuite: " + selectedCiphersuite);
            System.out.println("[PROXY] Ready for UDP forwarding with quantum-resistant encryption!");

        } catch (Exception e) {
            System.err.println("[PROXY] PQ-SHP handshake failed: " + e.getMessage());
            e.printStackTrace();
            throw e;
        }
    }

    static void performForwarding() throws Exception {
        Properties properties = new Properties();
        String forwardingConfig = Files.exists(Paths.get("config-shp.properties"))
                ? "config-shp.properties"
                : "config.properties";
        try (InputStream inputStream = new FileInputStream(forwardingConfig)) {
            properties.load(inputStream);
        }
        String remote = properties.getProperty("remote");
        String destinations = properties.getProperty("localdelivery");

        SocketAddress inSocketAddress = parseSocketAddress(remote);
        Set<SocketAddress> outSocketAddressSet = Arrays.stream(destinations.split(",")).map(s -> parseSocketAddress(s))
                .collect(Collectors.toSet());

        // Create input socket
        DatagramSocket inSocket = new DatagramSocket(null);
        inSocket.setReuseAddress(true);
        inSocket.bind(inSocketAddress);

        DatagramSocket outSocket = new DatagramSocket();
        byte[] buffer = new byte[65535];

        System.out.println("[PROXY] Listening on " + inSocketAddress);
        System.out.println("[PROXY] Forwarding to: " + outSocketAddressSet);
        System.out.println("[PROXY] Forwarding config: " + forwardingConfig);

        while (true) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            inSocket.receive(packet);

            if (packet.getLength() < 4) {
                continue;
            }

            byte type = buffer[1];
            int payloadSize = ((buffer[2] & 0xFF) << 8) | (buffer[3] & 0xFF);
            if (type != DATA_FRAME || payloadSize <= 0 || payloadSize > packet.getLength() - 4) {
                continue;
            }

            byte[] payload = Arrays.copyOfRange(buffer, 4, 4 + payloadSize);
            byte[] clearVideoFrame = derivedKey != null && derivedHmacKey != null
                    ? decryptAndVerify(payload)
                    : payload;

            for (SocketAddress outSocketAddress : outSocketAddressSet) {
                outSocket.send(new DatagramPacket(clearVideoFrame, clearVideoFrame.length, outSocketAddress));
            }
            System.out.print(".");
        }
    }

    static byte[] decryptAndVerify(byte[] encryptedWithMac) throws Exception {
        int hmacLength = 32;
        int ivLength = 16;

        if (encryptedWithMac.length < ivLength + hmacLength) {
            throw new Exception("[PROXY] Packet too short for IV + HMAC");
        }

        byte[] iv = Arrays.copyOfRange(encryptedWithMac, 0, ivLength);
        int encryptedLength = encryptedWithMac.length - ivLength - hmacLength;
        byte[] encryptedPayload = Arrays.copyOfRange(encryptedWithMac, ivLength, ivLength + encryptedLength);
        byte[] receivedHmac = Arrays.copyOfRange(encryptedWithMac, ivLength + encryptedLength, encryptedWithMac.length);

        Mac hmacVerify = Mac.getInstance("HmacSHA256");
        hmacVerify.init(new SecretKeySpec(derivedHmacKey, 0, derivedHmacKey.length, "HmacSHA256"));
        byte[] computedHmac = hmacVerify.doFinal(encryptedPayload);
        if (!MessageDigest.isEqual(computedHmac, receivedHmac)) {
            throw new Exception("[PROXY] HMAC verification failed");
        }

        Cipher decipher = Cipher.getInstance(selectedCiphersuite);
        SecretKeySpec keySpec = new SecretKeySpec(derivedKey, 0, derivedKey.length, "AES");
        if (selectedCiphersuite.contains("GCM")) {
            decipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
        } else {
            decipher.init(Cipher.DECRYPT_MODE, keySpec, new IvParameterSpec(iv));
        }
        return decipher.doFinal(encryptedPayload);
    }

    static SocketAddress parseSocketAddress(String addr) {
        String[] parts = addr.split(":");
        return new InetSocketAddress(parts[0], Integer.parseInt(parts[1]));
    }
}
