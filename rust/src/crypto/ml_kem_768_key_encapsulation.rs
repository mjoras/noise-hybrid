use super::ml_kem::impl_ml_kem;

/// ML-KEM-768, as "MLKEM768" in a Noise protocol name.
///
/// Public keys are 1184 bytes, ciphertexts are 1088 bytes and shared
/// secrets are 32.
#[derive(Debug, Clone, Copy, Default)]
pub struct MlKem768KeyEncapsulation;

impl_ml_kem!(
    MlKem768KeyEncapsulation,
    name: "MLKEM768",
    module: mlkem768,
    public_key: MlKem768PublicKey / 1184,
    private_key: MlKem768PrivateKey / 2400,
    ciphertext: MlKem768Ciphertext / 1088,
);
