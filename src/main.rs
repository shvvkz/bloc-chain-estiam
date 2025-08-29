use rsa::{RsaPrivateKey, RsaPublicKey, pkcs1v15::SigningKey};
use rsa::signature::{Signer, SignatureEncoding};
use rsa::pkcs8::EncodePublicKey;
use rand::thread_rng;
use sha2::{Sha256, Digest};
use hex;

fn generate_key_pair() -> (RsaPublicKey, RsaPrivateKey) {
    let mut rng = thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("Erreur génération clé privée");
    let public_key = RsaPublicKey::from(&private_key);
    (public_key, private_key)
}

fn hash_data(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn sign_data(private_key: &RsaPrivateKey, data: &[u8]) -> Vec<u8> {
    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    signing_key.sign(data).to_vec()
}

fn main() {
    let (pub_key, priv_key) = generate_key_pair();
    let pub_bytes = pub_key.to_public_key_pem(Default::default()).unwrap().as_bytes().to_vec();
    println!("Clé publique: {:?}\n Clé privé: {:?}\n", pub_key, priv_key);
    // Étape 1
    let message1 = [b"Bonjour le monde !".as_ref(), pub_bytes.as_ref()].concat();
    let hash1_1 = hash_data(&message1);
    let signature1 = sign_data(&priv_key, &hash1_1);
    let hash1_2 = hash_data(&signature1);
    println!("Résultat étape 1 (Haché1.2) : {}", hex::encode(&hash1_2));
    println!("Signature étape 1 : {}\n", hex::encode(&signature1));

    // Étape 2
    let message2 = [hash1_2.as_ref(), pub_bytes.as_slice()].concat();
    let hash2_1 = hash_data(&message2);
    let signature2 = sign_data(&priv_key, &hash2_1);
    let hash2_2 = hash_data(&signature2);

    println!("Résultat étape 2 (Haché2.2) : {}", hex::encode(&hash2_2));
    println!("Signature étape 2 : {}\n", hex::encode(&signature2));
    // Étape 3
    let message3 = [hash2_2.as_ref(), pub_bytes.as_slice()].concat();
    let hash3_1 = hash_data(&message3);
    let signature3 = sign_data(&priv_key, &hash3_1);
    let hash3_3 = hash_data(&signature3);

    println!("Résultat final (Haché3.3) : {}", hex::encode(hash3_3));
}
