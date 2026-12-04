
// use std::time::Instant;

// use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use verkle_tree::{Commitment, ProofNode_point as ProofNode, ProverParams, VerifierParams, VerkleTree_point as VerkleTree};
use ed25519_dalek::{SigningKey, Signature, Signer};

use crate::helpingfunctions_point::*;

pub fn client_auth(x: &[Vec<u8>], leaves: &[Vec<u8>], width: usize,indices_u32: &[u32], pp: ProverParams)
            -> (Commitment,Vec<Option<ProofNode>>, Vec<Vec<u8>>){
    let indices_to_prove: Vec<usize> = indices_u32.iter().map(|i| *i as usize).collect();
    //let buildtree = Instant::now();
    let verkle_tree: VerkleTree =VerkleTree::new(leaves, width, pp).expect("Failed to create VerkleTree");
    //println!("Verkle tree client {:?}", buildtree.elapsed());

    //let findcomm = Instant::now();
    let commit:Commitment = VerkleTree::root_commitment(&verkle_tree).unwrap();
    //println!("commitment found {:?}", findcomm.elapsed());

    //let startproof = Instant::now();
    let mut proof: Vec<Option<ProofNode>> = VerkleTree::proof( &verkle_tree, indices_to_prove.to_vec(), leaves);
    proof.retain(|node| node.is_some());
    //println!("proof found {:?}", startproof.elapsed());

   let selected_x: Vec<Vec<u8>> = indices_to_prove.iter().map(|&i| x[i].clone()).collect();

    (commit, proof, selected_x)

}

#[allow(clippy::too_many_arguments)]
pub fn judge (root: Commitment, r: u8, proof_verkle: Vec<Option<ProofNode>>, width: usize, depth: usize, indices: Vec<u32>, selected_x: Vec<Vec<u8>>, id: u8, sk: SigningKey, pp: VerifierParams)
    -> Signature {
    
    let selected_hat_x = build_hat_x(selected_x.clone(), id, r);
    let leaves: Vec<Vec<u8>> = hash_to_leaves(&selected_hat_x);

    // Check the verkle tree proofs with these values
    //let verkleprooftest = Instant::now();
    let indices_usize = indices.iter().map(|ind| *ind as usize).collect();
    assert!(VerkleTree::verify(root.clone(), proof_verkle, width, indices_usize, depth, leaves,pp));
    //println!("verkle proofs checked");
    
    // return signature of the root
    let root_u8 = VerkleTree::map_commitment_to_vec_u8(&root);
    sk.sign(&root_u8)
}
