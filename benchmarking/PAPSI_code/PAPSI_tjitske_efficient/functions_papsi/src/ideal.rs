
use std::collections::HashSet;




pub fn ideal_functionality(x: &[Vec<u8>],y: &[Vec<u8>]) -> Vec<Vec<u8>>{
    let setx: HashSet<Vec<u8>> = x.iter().cloned().collect();
    let sety: HashSet<Vec<u8>> = y.iter().cloned().collect();
    let intersection  = setx.intersection(&sety);
    intersection.cloned().collect()
}