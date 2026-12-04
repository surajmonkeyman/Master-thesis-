
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use verkle_tree::{VerkleTree, ProofNode};
use ark_bls12_381::{Fr, G1Affine};
use ed25519_dalek::{SigningKey, Signature, Signer};


use crate::helpingfunctions::*;

pub fn client_side_batch(x: &[Vec<u8>], hat_x: &Vec<Fr>, width: usize,indices_1: &[u32])
            -> (G1Affine,Vec<Option<ProofNode>>, Vec<Vec<u8>>){
    let indices_to_prove: Vec<usize> = indices_1.iter().map(|i| *i as usize).collect();
    //let buildtree = Instant::now();
    let verkle_tree: VerkleTree =VerkleTree::new(hat_x, width).expect("Failed to create VerkleTree");
    //println!("Verkle tree client {:?}", buildtree.elapsed());

    //let findcomm = Instant::now();
    let commit: G1Affine = VerkleTree::root_commitment(&verkle_tree).unwrap();
    //println!("commitment found {:?}", findcomm.elapsed());

    //let startproof = Instant::now();
    let mut proof: Vec<Option<ProofNode>> = VerkleTree::proof( &verkle_tree, indices_to_prove.to_vec(), hat_x);
    proof.retain(|node| node.is_some());
    //println!("proof found {:?}", startproof.elapsed());

    let selected_x: Vec<Vec<u8>> = indices_to_prove.iter().map(|&i| x[i].clone()).collect();
    (commit, proof, selected_x)

}

#[allow(clippy::too_many_arguments)]
pub fn judge_side_batch (root: G1Affine, r: Fr, proof_verkle: Vec<Option<ProofNode>>, width: usize, depth: usize, indices: Vec<u32>, selected_x: Vec<Vec<u8>>, id: u8, sk: SigningKey)
    -> Signature {
    //TODO actually make verkle proofs test also on commitment chain. 
    
    let selected_hat_x = build_hat_x(selected_x.clone(), id, r);

    // Check the verkle tree proofs with these values
    //let verkleprooftest = Instant::now();
    let indices_usize = indices.par_iter().map(|ind| *ind as usize).collect();
    assert!(VerkleTree::verify(root, proof_verkle, width, indices_usize, depth, selected_hat_x));
    //println!("verkle proofs checked");
    //println!("verkle proofs checked {:?}", verkleprooftest.elapsed());
   
    // return signature of the root
    let root_u8 = root_to_u8(root);
    sk.sign(&root_u8)
    //root*sk
}
