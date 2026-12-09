use super::ml_kem::impl_ml_kem;

/// ML-KEM-1024, as "MLKEM1024" in a Noise protocol name.
///
/// Public keys are 1568 bytes, ciphertexts are 1568 bytes and shared
/// secrets are 32.
#[derive(Debug, Clone, Copy, Default)]
pub struct MlKem1024KeyEncapsulation;

impl_ml_kem!(
    MlKem1024KeyEncapsulation,
    name: "MLKEM1024",
    module: mlkem1024,
    public_key: MlKem1024PublicKey / 1568,
    private_key: MlKem1024PrivateKey / 3168,
    ciphertext: MlKem1024Ciphertext / 1568,
);
