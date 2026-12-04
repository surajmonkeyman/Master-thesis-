
// use std::time::Instant;

// use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use rs_merkle::{MerkleTree, algorithms::Sha256, MerkleProof};
use ed25519_dalek::{SigningKey, Signature, Signer};
use random_number::random;

use crate::helpingfunctions_merkle::*;

pub fn client_side_batch(x: &[Vec<u8>], blind_x: Vec<Vec<u8>>, client_id : u8, r1: u8, leaves: Vec<[u8; 32]>, indices_u32: &[u32])
            -> ([u8; 32], Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>, u32, Vec<Vec<u8>>){
    let mut indices_to_prove: Vec<usize> = indices_u32.iter().map(|i| *i as usize).collect();
    indices_to_prove.sort();
    
    //let buildtree = Instant::now();
    let merkle_tree = MerkleTree::<Sha256>::from_leaves(&leaves);
    //println!("Verkle tree client {:?}", buildtree.elapsed());

    //let findcomm = Instant::now();
    let root: [u8; 32] = merkle_tree.root().expect("couldn't get the merkle root");
    //println!("commitment found {:?}", findcomm.elapsed());

    //let startproof = Instant::now();
    let proof: MerkleProof<Sha256> = merkle_tree.proof( &indices_to_prove);
 
    let short_proof: Vec<u8> = proof.to_bytes();
    //println!("proof found {:?}", startproof.elapsed());

    // Add proof of blinded x and x
    // SIDE OF THE CLIENT EEA
    // First compute the elements, x_i and H_1(x_i)^r we need
    let selected_x: Vec<Vec<u8>> = indices_to_prove.iter().map(|&i| x[i].clone()).collect();
    let selected_blind: Vec<Vec<u8>> = indices_to_prove.iter().map(|&i| blind_x[i].clone()).collect();
    /* to generate a proof the prover first samles a random element z */
    let z: u8 = 8;
    /* then the prover computes t_i= H_1(x_i)^z */
    let proof_eea_t_i: Vec<Vec<u8>>= blind_merkle_x(selected_x.clone(), client_id, z as u32);
    
    // Compute the value c = H({t_i,H_1(x_i)})
    // Compute H_1(x_i||ID)
    let h_1_x: Vec<Vec<u8>> =blind_merkle_x(selected_x.clone(), client_id, 1);

    // Computed {t_i,H_1(x_i)}
    let combined: (Vec<Vec<u8>>,Vec<Vec<u8>>) = proof_eea_t_i.iter().cloned().zip(h_1_x).collect();
    // Then hash together
    let c: u32 = hash_h(combined) as u32;
    /* The prover sends t_i, and s=z+cr */
    let proof_eea_s: u32 = (z as u32) +c*(r1 as u32);

    (root, short_proof, selected_x, selected_blind, proof_eea_s, proof_eea_t_i)

}

#[allow(clippy::too_many_arguments)]
pub fn judge_side_batch (root: [u8; 32], r: u8, proof_bytes:  Vec<u8>, indices: Vec<u32>, selected_x: Vec<Vec<u8>>, selected_blind: Vec<Vec<u8>>, client_id: u8, sk: SigningKey, size_tree: usize, proof_eea_s: u32, proof_eea_t_i: Vec<Vec<u8>>)
    -> Signature {
    
    let proof = MerkleProof::<Sha256>::try_from(proof_bytes).expect("Judge couldn't parse proof");
    // let selected_hat_x = build_hat_x(selected_x.clone(), client_id, r);
    let selected_hat_x = build_hat_x(selected_blind.clone(), client_id, r);
    let leaves: Vec<[u8; 32]> = hash_to_leaves(&selected_hat_x);

    // Check the verkle tree proofs with these values
    //let verkleprooftest = Instant::now();
    let mut indices_usize: Vec<usize> = indices.iter().map(|ind| *ind as usize).collect();
        indices_usize.sort();
    assert!(proof.verify(root, &indices_usize, &leaves, size_tree), "Merkle proof was incorrect");

    // SIDE JUDGE EEA PROOFS   
    // First we need to compute H_1(x_i||ID)^s where s= proof_eea_s
    let h_1_x_s: Vec<Vec<u8>> = blind_merkle_x(selected_x.clone(), client_id, proof_eea_s as u32);

    // Compute the value c = H({t_i,H_1(x_i)})
    // Compute H_1(x_i)
    let h_1_x: Vec<Vec<u8>> =blind_merkle_x(selected_x.clone(), client_id, 1);
    // Computed {t_i,H_1(x_i)}
    let combined: (Vec<Vec<u8>>,Vec<Vec<u8>>) = proof_eea_t_i.iter().cloned().zip(h_1_x).collect();
    // Then hash this.
    let c: u8 = hash_h(combined);

    // check the EEA proof with these values
    assert!(check_eea_proof(h_1_x_s, proof_eea_t_i, selected_blind, c as u32), "eea proofs were incorrect");

    // return signature of the root
    sk.sign(&root)
    //root*sk
}
