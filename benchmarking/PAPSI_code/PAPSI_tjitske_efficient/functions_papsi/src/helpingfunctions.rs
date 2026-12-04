use ark_bls12_381::{Fr, G1Affine};
use random_number::random;
use std::{collections::HashSet, fs::File, hash::{DefaultHasher, Hash, Hasher}, io::{BufRead, BufReader}};

use ark_serialize::{CanonicalSerialize};
use sha2::{Sha256, Digest};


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

pub fn hash_1 (t :Vec<u8>) -> Fr{
    let mut x: DefaultHasher = DefaultHasher::new();
    t.hash(&mut x);
    Fr::from(x.finish())
}

pub fn build_hat_x (x: Vec<Vec<u8>>, id : u8, r: Fr) -> Vec<Fr> {
    // Add the client ID to each element of x, hash them all and raise them to r.
    let hat_x: Vec<Fr> = (x).iter()
        .map(|vec|{
            let mut v = vec.clone();
            v.push(id);
            hash_1(v)*r}).collect();
    hat_x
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


pub fn intersection(vx: Vec<Fr>, vy: Vec<Fr>) -> Vec<usize> {
    let set1: HashSet<_> = vx.clone().into_iter().collect();
    let set2: HashSet<_> = vy.into_iter().collect();
    let same: Vec<Fr> = set1.intersection(&set2).cloned().collect();
    let mut list_index :Vec<usize>= Vec::new();
    for elintersect in same {
        list_index.push(vx.iter().position(|n| *n == elintersect).expect("help intersection"));
    }
    list_index
}
