use std::fs::OpenOptions;
use std::io::Write;
use ark_std::iterable::Iterable;
use ed25519_dalek::{SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH};
use random_number::random;
use rand::prelude::*;
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use statrs::statistics::Statistics;
use verkle_tree::paramgen_from_seed;
use std::time::Instant;
use verkle_tree::{ProofNode_point as ProofNode, COMMIT_LEN};
use mod_exp::mod_exp;

use functions_papsi_merkle::*;

fn check_eea (h_1_x_s: Vec<Vec<u8>>, t_i: Vec<Vec<u8>>, blind:Vec<Vec<u8>>, c: u32) -> bool {
    h_1_x_s.iter()
        .zip(blind.iter())
        .zip(t_i.iter())
        .all(|((x,b),t)| {
            let h_i_c = mod_exp(u32::from_ne_bytes(b.clone().try_into().unwrap()) as u64, c as u64, 4294967291);
            *x == (((u32::from_ne_bytes(t.clone().try_into().unwrap())as u64 * (h_i_c)) % 4294967291) as u32).to_ne_bytes()
        })
}

fn main() {
    println!("Hello world");

    let r1: u8 = 4;
    let indices_to_prove: Vec<usize> = vec![1,3];
    let client_id = 37;
    let x: Vec<Vec<u8>> = vec![vec![2,4],vec![6,77],vec![8,10], vec![99,12], vec![33,37]];

    let blind_x: Vec<Vec<u8>> =blind_merkle_x(x.clone(), client_id, r1 as u32);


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
    //println!("EEA proofs finished {:?}", starteea.elapsed());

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
   println!("{}", check_eea(h_1_x_s, proof_eea_t_i, selected_blind, c as u32));
}