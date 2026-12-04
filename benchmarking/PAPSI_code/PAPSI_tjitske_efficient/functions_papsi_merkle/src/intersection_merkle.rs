use std::collections::HashSet;

use random_number::random;
use ed25519_dalek::{VerifyingKey, Signature, Verifier};
use rs_merkle::{MerkleTree, algorithms::Sha256};
use mod_exp::mod_exp;

use crate::helpingfunctions_merkle::*;


pub fn server (y: Vec<Vec<u8>>, hat_x: Vec<u32>, signature_root: Signature, pk: VerifyingKey, client_id : u8) -> (Vec<u32>, Vec<u32>) {

    /*  Then the server has to verify themselfs that the clients set is good
    The client sends signature_root and hat_x 
    The server builds a verkle tree and checks the signature of the root*/

    //let buildtree = Instant::now();
    let leaves: Vec<[u8; 32]> = hash_to_leaves(&hat_x);
    let server_builds_verkle_tree: MerkleTree<Sha256>  = MerkleTree::<Sha256>::from_leaves(&leaves);
    //println!("Verkle tree server {:?}", buildtree.elapsed());

    //let checks = Instant::now();
    let server_root = server_builds_verkle_tree.root().expect("couldn't get the merkle root");
    assert!(pk.verify(&server_root, &signature_root).is_ok()); 
    //println!("signature checked {:?}", checks.elapsed());
    
    // The server chooses s
    //let preparetime = Instant::now();
    let s: u8 = random!();
    let hat_y: Vec<u32> = build_hat_x(y, client_id, s);
    let tilde_x: Vec<u32> =  hat_x.into_iter().map(|el:u32 |{
        mod_exp(el as u64, s as u64, 4294967291) as u32
        }).collect();
    //println!("proparing intersection sets {:?}", preparetime.elapsed());
    (hat_y, tilde_x)
}

// pub fn client_intersects (hat_y: Vec<u32>, tilde_x: Vec<u32>, r: u8, x : Vec<Vec<u8>>) -> Vec<Vec<u8>>{

//     let tilde_y: Vec<u32> = hat_y.into_iter().map(|el:u32| {
//         mod_exp(el as u64, r as u64, 4294967291) as u32
//         }).collect();
//     //println!("unwrap sets and calculated tilde y");
//     let index_intersection = intersection_point(&tilde_x, &tilde_y);
//     index_intersection.iter().map(|ind| x[*ind].clone()).collect()
// }


// pub fn client_intersects (hat_y: &[u32], tilde_x: Vec<u32>, r: u8, x : Vec<Vec<u8>>) -> Vec<Vec<u8>>{

//     // The client calculates tilde y and the intersection.
//     let tilde_y: HashSet<_> = hat_y.into_iter().map(|el: &u32|{
//         mod_exp(*el as u64, r as u64, 4294967291) as u32
//     } ).collect();
//     //println!("unwrap sets and calculated tilde y");
//     let setx: HashSet<_> = tilde_x.clone().into_iter().collect();
//     //let set2: HashSet<_> = vy.into_iter().collect();
//     let same: HashSet<_> = setx.intersection(&tilde_y).collect();
//     let mut list_index :Vec<usize>= Vec::new();
//     for elintersect in same {
//         list_index.push(tilde_x.iter().position(|n| n == elintersect).expect("help intersection"));
//     }
//     //let index_intersection = intersection(tilde_x, tilde_y);
//     //println!("computed intersection");
//     list_index.iter().map(|ind| x[*ind].clone()).collect()
//     // for i in 0.. index_intersection.len()  {
//     //     output.push(x[index_intersection[i]].clone());
//     // }
//     // output 
// }


pub fn client_intersects(hat_y: &[u32], tilde_x: Vec<u32>, r: u8, x : Vec<Vec<u8>>) -> Vec<Vec<u8>>{

    // The client calculates tilde y and the intersection.
    let tilde_y: HashSet<_> = hat_y.iter().map(|el: &u32|{
        mod_exp(*el as u64, r as u64, 4294967291) as u32
    } ).collect();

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