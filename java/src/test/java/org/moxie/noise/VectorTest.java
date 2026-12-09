package org.moxie.noise;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.moxie.noise.crypto.AesGcmCipher;
import org.moxie.noise.crypto.CipherSuite;
import org.moxie.noise.crypto.DiffieHellman;
import org.moxie.noise.crypto.DiffieHellmanKeyEncapsulation;
import org.moxie.noise.crypto.HybridKeyEncapsulation;
import org.moxie.noise.crypto.KeyEncapsulation;
import org.moxie.noise.crypto.MlKem1024KeyEncapsulation;
import org.moxie.noise.crypto.MlKem768KeyEncapsulation;
import org.moxie.noise.crypto.P384DiffieHellman;
import org.moxie.noise.crypto.P521DiffieHellman;
import org.moxie.noise.crypto.Sha512Hash;
import org.moxie.noise.crypto.X448DiffieHellman;
import org.moxie.noise.keys.NoiseKeyPair;
import org.moxie.noise.pattern.HandshakePattern;
import org.moxie.noise.pattern.Role;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Replays the transcripts in vectors/vectors.json, which come from a
 * reference script that shares no code with this library.
 */
class VectorTest {

  private static final Path VECTORS = Path.of("..", "vectors", "vectors.json");

  static Stream<JsonNode> vectors() throws Exception {
    JsonNode vectors = new ObjectMapper().readTree(VECTORS.toFile()).get("vectors");

    return StreamSupport.stream(vectors.spliterator(), false);
  }

  @Test
  void coversEveryPattern() throws Exception {
    List<HandshakePattern> covered = new ArrayList<>();

    for (JsonNode vector : vectors().toList()) {
      covered.add(NoiseProtocol.forName(vector.get("protocol_name").asText()).getPattern());
    }

    assertEquals(6 * HandshakePattern.values().length, covered.size());
    assertEquals(EnumSet.allOf(HandshakePattern.class), covered.stream().collect(Collectors.toSet()));
  }

  @ParameterizedTest
  @MethodSource("vectors")
  void reproducesTranscript(JsonNode vector) throws Exception {
    HandshakePattern           pattern    = NoiseProtocol.forName(vector.get("protocol_name").asText()).getPattern();
    Map<Role, NoiseKeyPair>    statics    = createStatics(vector, pattern);
    Map<Role, ScriptedRandom>  randoms    = createRandoms(vector);
    Map<Role, HandshakeState>  handshakes = createHandshakes(vector, pattern, statics, randoms);
    Map<Role, CipherStatePair> ciphers    = new EnumMap<>(Role.class);

    assertEquals(pattern.getMessages().size(), vector.get("handshake").size());

    for (JsonNode message : vector.get("handshake")) {
      Role   sender  = roleOf(message.get("sender"));
      byte[] payload = bytes(message.get("payload"));
      byte[] written = handshakes.get(sender).writeMessage(payload);

      assertEquals(message.get("message").asText(), HexFormat.of().formatHex(written));
      assertArrayEquals(payload, handshakes.get(sender.getPeer()).readMessage(written));
    }

    for (Role role : Role.values()) {
      assertEquals(HandshakeState.Action.SPLIT, handshakes.get(role).getAction());
      assertEquals(vector.get("handshake_hash").asText(), HexFormat.of().formatHex(handshakes.get(role).getHandshakeHash()));
      assertTrue(randoms.get(role).isExhausted());

      ciphers.put(role, handshakes.get(role).split());
    }

    for (JsonNode message : vector.get("transport")) {
      Role   sender    = roleOf(message.get("sender"));
      byte[] payload   = bytes(message.get("payload"));
      byte[] encrypted = ciphers.get(sender).getSender().encryptWithAd(null, payload);

      assertEquals(message.get("message").asText(), HexFormat.of().formatHex(encrypted));
      assertArrayEquals(payload, ciphers.get(sender.getPeer()).getReceiver().decryptWithAd(null, encrypted));
    }
  }

  private Map<Role, NoiseKeyPair> createStatics(JsonNode vector, HandshakePattern pattern) {
    Map<Role, NoiseKeyPair> statics = new EnumMap<>(Role.class);

    for (Role role : Role.values()) {
      assertEquals(pattern.hasStatic(role), partyOf(vector, role).has("static"));

      if (pattern.hasStatic(role)) {
        JsonNode       key     = partyOf(vector, role).get("static");
        ScriptedRandom random  = new ScriptedRandom(bytes(key.get("kem_seed")), dhSeed(vector, key.get("dh_private")));
        NoiseKeyPair   keyPair = createSuite(vector, random).generateKeyPair();

        assertEquals(key.get("public").asText(), HexFormat.of().formatHex(keyPair.getPublicKey().serialize()));
        assertTrue(random.isExhausted());

        statics.put(role, keyPair);
      }
    }

    return statics;
  }

  /**
   * A party draws randomness for its ephemeral key first, then for each
   * encapsulation in turn. Each draw is for ML-KEM and then for the
   * Diffie-Hellman function.
   */
  private Map<Role, ScriptedRandom> createRandoms(JsonNode vector) {
    Map<Role, ScriptedRandom> randoms = new EnumMap<>(Role.class);

    for (Role role : Role.values()) {
      JsonNode     party  = partyOf(vector, role);
      List<byte[]> script = new ArrayList<>();

      if (party.has("ephemeral")) {
        script.add(bytes(party.get("ephemeral").get("kem_seed")));
        script.add(dhSeed(vector, party.get("ephemeral").get("dh_private")));
      }

      for (JsonNode encapsulation : party.get("encapsulations")) {
        script.add(bytes(encapsulation.get("kem_random")));
        script.add(dhSeed(vector, encapsulation.get("dh_private")));
      }

      randoms.put(role, new ScriptedRandom(script.toArray(byte[][]::new)));
    }

    return randoms;
  }

  private Map<Role, HandshakeState> createHandshakes(JsonNode                  vector,
                                                     HandshakePattern          pattern,
                                                     Map<Role, NoiseKeyPair>   statics,
                                                     Map<Role, ScriptedRandom> randoms)
  {
    Map<Role, HandshakeState> handshakes = new EnumMap<>(Role.class);

    for (Role role : Role.values()) {
      NoiseProtocol          protocol = new NoiseProtocol(pattern, createSuite(vector, randoms.get(role)));
      HandshakeState.Builder builder  = HandshakeState.newBuilder(protocol, role).setPrologue(bytes(vector.get("prologue")));

      assertEquals(vector.get("protocol_name").asText(), protocol.getName());

      if (pattern.hasStatic(role)) {
        builder.setLocalStaticKeyPair(statics.get(role));
      }

      if (pattern.isStaticKnownInAdvance(role.getPeer())) {
        builder.setRemoteStaticKey(statics.get(role.getPeer()).getPublicKey());
      }

      handshakes.put(role, builder.build());
    }

    return handshakes;
  }

  private CipherSuite createSuite(JsonNode vector, SecureRandom random) {
    return new CipherSuite(new HybridKeyEncapsulation(createMlKem(vector, random), new DiffieHellmanKeyEncapsulation(createDiffieHellman(vector, random))),
                           new AesGcmCipher(),
                           new Sha512Hash());
  }

  private KeyEncapsulation createMlKem(JsonNode vector, SecureRandom random) {
    return switch (mlKemOf(vector)) {
      case "MLKEM768"  -> new MlKem768KeyEncapsulation(random);
      case "MLKEM1024" -> new MlKem1024KeyEncapsulation(random);
      default          -> throw new IllegalArgumentException(vector.get("protocol_name").asText());
    };
  }

  private DiffieHellman createDiffieHellman(JsonNode vector, SecureRandom random) {
    return switch (diffieHellmanOf(vector)) {
      case "448"  -> new X448DiffieHellman(random);
      case "P384" -> new P384DiffieHellman(random);
      case "P521" -> new P521DiffieHellman(random);
      default     -> throw new IllegalArgumentException(vector.get("protocol_name").asText());
    };
  }

  /**
   * The random bytes that make the JDK generate a given private key.
   *
   * For X448 those are the private key itself. For a NIST curve the JDK
   * draws eight bytes more than a scalar, reads them as a little-endian
   * number and reduces it by the group order, so a scalar comes out
   * unchanged if it is given backwards and padded with zeros.
   */
  private byte[] dhSeed(JsonNode vector, JsonNode privateKey) {
    byte[] scalar = bytes(privateKey);

    if (diffieHellmanOf(vector).equals("448")) {
      return scalar;
    }

    byte[] seed = new byte[scalar.length + 8];

    for (int i = 0; i < scalar.length; i++) {
      seed[i] = scalar[scalar.length - 1 - i];
    }

    return seed;
  }

  /**
   * @return the Diffie-Hellman name in a vector's protocol name, such as "P521"
   */
  private String diffieHellmanOf(JsonNode vector) {
    String suite = vector.get("protocol_name").asText().split("_")[2];

    return suite.substring(suite.indexOf('+') + 1);
  }

  private String mlKemOf(JsonNode vector) {
    String suite = vector.get("protocol_name").asText().split("_")[2];

    return suite.substring(0, suite.indexOf('+'));
  }

  private JsonNode partyOf(JsonNode vector, Role role) {
    return vector.get(role.name().toLowerCase());
  }

  private Role roleOf(JsonNode sender) {
    return Role.valueOf(sender.asText().toUpperCase());
  }

  private byte[] bytes(JsonNode hex) {
    return HexFormat.of().parseHex(hex.asText());
  }
}
