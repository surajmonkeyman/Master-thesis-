
use std::collections::HashSet;




pub fn ideal_functionality(x: &[Vec<u8>],y: &[Vec<u8>]) -> Vec<Vec<u8>>{
    let setx: HashSet<Vec<u8>> = x.iter().cloned().collect();
    let sety: HashSet<Vec<u8>> = y.iter().cloned().collect();
    let intersection  = setx.intersection(&sety);
    //intersection.cloned().collect()
    let same: Vec<Vec<u8>> = intersection.cloned().collect();
    let mut list_index :Vec<usize>= Vec::new();
    for elintersect in same {
        list_index.push(x.iter().position(|n| *n == elintersect).expect("help intersection"));
    }
    list_index.iter().map(|ind| x[*ind].clone()).collect()
}
