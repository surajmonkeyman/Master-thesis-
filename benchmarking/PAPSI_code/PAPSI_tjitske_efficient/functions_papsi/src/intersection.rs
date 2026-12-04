
use random_number::random;
use ed25519_dalek::{VerifyingKey, Signature, Verifier};
use verkle_tree::VerkleTree;
use ark_bls12_381::Fr;

use crate::helpingfunctions::*;


pub fn server (y: Vec<Vec<u8>>, hat_x: Vec<Fr>, signature_root: Signature, pk: VerifyingKey, width: usize, client_id : u8) -> (Vec<Fr>, Vec<Fr>) {

    /*  Then the server has to verify themselfs that the clients set is good
    The client sends signature_root and hat_x 
    The server builds a verkle tree and checks the signature of the root*/

    //let buildtree = Instant::now();
    let server_builds_verkle_tree: VerkleTree = VerkleTree::new(&hat_x, width).expect("Failed to create VerkleTree");
    //println!("Verkle tree server {:?}", buildtree.elapsed());

    //let checks = Instant::now();
    let server_finds_root = VerkleTree::root_commitment(&server_builds_verkle_tree).unwrap();
    let server_root = root_to_u8(server_finds_root);
    assert!(pk.verify(&server_root, &signature_root).is_ok()); 
    // let left_hand_side= Bls12_381::pairing(signature_root,gen2);
    // let right_hand_side = Bls12_381::pairing(server_finds_root, pk);
    // assert!(left_hand_side == right_hand_side);
    //
    //println!("signature checked {:?}", checks.elapsed());
    
    // The server chooses s
    //let preparetime = Instant::now();
    let rand: u8 = random!();
    let s: Fr = Fr::from(rand);
    let hat_y: Vec<Fr> = build_hat_x(y, client_id, s);
    let tilde_x: Vec<Fr> =  hat_x.into_iter().map(|el: Fr|el*s ).collect();
    //println!("proparing intersection sets {:?}", preparetime.elapsed());

    (hat_y, tilde_x)

}

pub fn client_intersects (hat_y: Vec<Fr>, tilde_x: Vec<Fr>, r: Fr, x : Vec<Vec<u8>>) -> Vec<Vec<u8>>{

    // The client calculates tilde y and the intersection.
    let tilde_y: Vec<Fr> = hat_y.into_iter().map(|el: Fr|el*r ).collect();
    
    let list_index: Vec<usize> = tilde_x.iter()
        .enumerate()
        .filter_map(|(i, item)| {
            if tilde_y.contains(item) {
                Some(i)
            } else {
                None
            }
        })
        .collect();
    
    list_index.iter().map(|ind| x[*ind].clone()).collect()
}