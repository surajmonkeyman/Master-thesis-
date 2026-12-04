use ark_bls12_381::G1Affine;
use random_number::random;
use std::{fs::File, hash::{DefaultHasher, Hash, Hasher}, io::{BufRead, BufReader}};

use ark_serialize::{CanonicalSerialize};
use sha2::{Sha256, Digest};
use mod_exp::mod_exp;


// This function generates a vector of size size with random integers
pub fn generate_random_vector(size: u8) -> Vec<u8>{
    /* This generates a random vector of type u8 */
    let mut vec: Vec<u8> = Vec::new(); 
    for _i in 0..size{
        vec.push(random!(0..9));
    }
    vec
}

// This function generates a vector of size number_of_cards of vectors of size 2
pub fn generate_cretit_cards (number_of_cards: usize) -> Vec<Vec<u8>>{
    let mut list: Vec<Vec<u8>> = Vec::new();
    for _i in 0 .. number_of_cards{
        list.push(generate_random_vector(10));
    }
    list
}

pub fn get_receiver_data (size_input: usize) -> Vec<Vec<u8>>{
    let file = File::open("Receiver.txt").expect("failed to open file");
    let reader = BufReader::new(file);

    let mut input:Vec<Vec<u8>> = Vec::with_capacity(size_input);
    for line in reader.lines() {
       let paswd = line.expect("failed to unrap line");
        if input.len()< size_input{
            //input.push(paswd.as_bytes().to_vec());
            input.push(paswd.into_bytes());
        }
        else {
            return input;
        }
    }
    input
}

pub fn get_sender_data (size_input: usize) -> Vec<Vec<u8>>{
    let file = File::open("Sender.txt").expect("failed to open file");
    let reader = BufReader::new(file);

    let mut input:Vec<Vec<u8>> = Vec::with_capacity(usize::pow(2,size_input as u32));
    for line in reader.lines() {
       let paswd = line.expect("failed to unrap line");
        if input.len()< size_input{
            //input.push(paswd.as_bytes().to_vec());
            input.push(paswd.into_bytes());
        }
        else {
            return input;
        }
    }
    input
}

pub fn hash_u32 (t :Vec<u8>) -> u32{
    let mut x: DefaultHasher = DefaultHasher::new();
    t.hash(&mut x);
    x.finish() as u32
}


pub fn build_hat_x (x: Vec<Vec<u8>>, id : u8, r: u8) -> Vec<u32> {
    // Add the client ID to each element of x, hash them all and raise them to r.
    let hat_x: Vec<u32> = (x).iter()
        .map(|vec|{
            let mut v = vec.clone();
            v.push(id);
            let new: u32 = hash_u32(v);
            mod_exp(new as u64, r as u64, 4294967291) as u32
            }).collect(); 
    hat_x
}

pub fn hash_to_leaves (hat_x : &[u32])-> Vec<Vec<u8>>{
    let mut hasher = Sha256::new();
    let leaves:Vec<Vec<u8>> = hat_x.iter().map(|hat: &u32|{
        hasher.update(hat.to_le_bytes());
        hasher.clone().finalize().to_vec()
    }).collect();
    leaves
}

pub fn root_to_u8 (root: G1Affine) -> Vec<u8>{
    let mut serialized = Vec::new();
    //a_x.serialize_uncompressed(&mut serialized).unwrap(); // Canonical form, 32 bytes
    root.serialize_compressed(&mut serialized).expect("failed to convert root to u8");
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    let result = hasher.finalize();
    result.to_vec()
}

//see tests in tests/intersect_tests.rs
// pub fn intersection_point(x: &[u32], y: &[u32]) -> Vec<usize> {
    
//     // println!("set x {}", x[0]);
//     // println!("set y {}", y[0]);
//     let setx: HashSet<u32> = x.iter().cloned().collect();
//     let sety: HashSet<u32> = y.iter().cloned().collect();
//     // println!("set x {:?}", setx);
//     // println!("set y {:?}", sety);
//     let intersection  = setx.intersection(&sety);
//     //println!("intersect {:?}", intersection);
//     let same: Vec<u32> = intersection.cloned().collect();
//    // println!("length intersection {}", same.len());
//    //println!("idices {:?}", same);
//     let mut list_index :Vec<usize>= Vec::new();
//     for elintersect in same {
//         list_index.push(x.iter().position(|n| *n == elintersect).expect("help intersection"));
//     }
//     list_index
// }