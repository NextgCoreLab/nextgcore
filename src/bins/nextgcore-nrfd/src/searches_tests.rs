use super::*;
use serde_json::json;

const HOUR: Duration = Duration::from_secs(3600);

fn profiles(n: usize) -> Vec<Value> {
    (0..n)
        .map(|i| json!({"nfInstanceId": i.to_string()}))
        .collect()
}

fn ids(body: &str) -> Vec<String> {
    let body: Value = serde_json::from_str(body).expect("JSON");
    let list = body["nfInstances"].as_array().expect("a list").iter();
    list.map(|p| p["nfInstanceId"].as_str().unwrap().to_string())
        .collect()
}

/// #2701: the part the answer had, and the whole result, until its lifetime ends.
#[test]
fn a_stored_search_gives_the_answer_and_the_whole_result_until_it_ends() {
    let (searches, now) = (Searches::default(), Instant::now());
    let id = searches.store(Some("a"), &profiles(3), 0..2, HOUR, now);
    let id = id.expect("stored");
    let read = |part, at| searches.read(&id, part, Some("a"), at);
    let (body, left) = read(Part::Answered, now).expect("found");
    assert_eq!((ids(&body), left), (vec!["0".into(), "1".into()], HOUR));
    let later = now + Duration::from_secs(600);
    let (body, left) = read(Part::Complete, later).expect("found");
    assert_eq!((ids(&body).len(), left.as_secs()), (3, 3000));
    assert!(read(Part::Complete, now + HOUR).is_none(), "ended");
    assert!(searches
        .read("other", Part::Complete, Some("a"), now)
        .is_none());
}

/// #2701: a result is for the consumer the search was made for.
#[test]
fn a_stored_search_is_read_by_its_consumer_alone() {
    let (searches, now) = (Searches::default(), Instant::now());
    let own = "4947a69a-f61b-4bc1-b9da-47c9c5d14b64";
    let store = |owner| searches.store(owner, &profiles(2), 0..1, HOUR, now);
    let bound = store(Some(own)).expect("stored");
    let free = store(None).expect("stored");
    let read = |id: &str, reader| searches.read(id, Part::Complete, reader, now).is_some();
    let upper = own.to_uppercase();
    for (reader, allowed) in [(Some(own), true), (Some(&upper), true), (Some("b"), false)] {
        assert_eq!(read(&bound, reader), allowed, "{reader:?}");
        assert!(read(&free, reader), "nothing was proven for it");
    }
    assert!(!read(&bound, None));
}

/// #2701: the number and the bytes are bounded, and one consumer does not take the place
/// of another.
#[test]
fn stored_searches_are_bounded() {
    let (searches, now) = (Searches::default(), Instant::now());
    let store = |owner: &str, at| searches.store(Some(owner), &profiles(1), 0..1, HOUR, at);
    let other = store("other", now).expect("stored");
    let own: Vec<String> = (0..=MAX_SEARCHES_PER_CONSUMER as u64)
        .map(|n| store("own", now + Duration::from_secs(n)).expect("stored"))
        .collect();
    let at = now + Duration::from_secs(60);
    let read = |id: &str, by| searches.read(id, Part::Complete, Some(by), at).is_some();
    assert!(!read(&own[0], "own"), "the oldest made room");
    assert!(own[1..].iter().all(|id| read(id, "own")));
    assert!(read(&other, "other"));

    // One result over its limit, and results that fill the store.
    let large = |bytes: usize| vec![json!({"nfInstanceId": "0", "x": "y".repeat(bytes)})];
    let store = |owner: &str, bytes, at| {
        let matches = large(bytes);
        searches.store(Some(owner), &matches, 0..1, HOUR, at)
    };
    assert_eq!(store("large", MAX_BYTES_PER_CONSUMER, now), None);
    let half = MAX_BYTES_PER_CONSUMER / 2 - 100;
    let consumers: Vec<String> = (0..12).map(|n| n.to_string()).collect();
    let stored: Vec<String> = (61..)
        .zip(&consumers)
        .map(|(n, owner)| store(owner, half, now + Duration::from_secs(n)).expect("stored"))
        .collect();
    let at = now + Duration::from_secs(90);
    let read = |id: &str, by: &str| searches.read(id, Part::Complete, Some(by), at).is_some();
    let kept: Vec<bool> = stored
        .iter()
        .zip(&consumers)
        .map(|(id, by)| read(id, by))
        .collect();
    assert_eq!(
        kept,
        [[false; 4].as_slice(), &[true; 8]].concat(),
        "the oldest go"
    );
    assert!(!read(&other, "other"), "it was the oldest of all");
    assert!(
        store("late", half, now + HOUR * 2).is_some(),
        "ended ones go"
    );
    let left = searches.by_id.lock().unwrap().len();
    assert_eq!(left, 1);
}

/// #2701: large results of one consumer take the place of its own oldest ones, as many as
/// it needs, and leave room for the others.
#[test]
fn one_consumer_cannot_fill_the_store() {
    let (searches, now) = (Searches::default(), Instant::now());
    let store = |owner: &str, bytes: usize, n: u64| {
        let matches = [json!({"nfInstanceId": "0", "x": "y".repeat(bytes)})];
        let at = now + Duration::from_secs(n);
        searches.store(Some(owner), &matches, 0..1, HOUR, at)
    };
    let quarter = MAX_BYTES_PER_CONSUMER / 4 - 100;
    let own: Vec<String> = (0..20)
        .map(|n| store("own", quarter, n).expect("stored"))
        .collect();
    let at = now + Duration::from_secs(60);
    let left = |ids: &[String]| {
        let read = |id: &&String| searches.read(id, Part::Answered, Some("own"), at).is_some();
        ids.iter().filter(read).count()
    };
    assert_eq!((left(&own[..16]), left(&own[16..])), (0, 4));
    let other = store("other", quarter * 4, 20);
    assert!(other.is_some(), "there is room for another");
    let next = store("own", quarter * 2, 21).expect("stored");
    assert_eq!((left(&own[..18]), left(&own[18..])), (0, 2));
    assert_eq!(left(&[next]), 1);
    // One that cannot be stored at all takes no place.
    assert_eq!(store("own", MAX_BYTES_PER_CONSUMER, 22), None);
    assert_eq!(left(&own[18..]), 2);
}

#[test]
fn the_number_of_stored_searches_is_bounded() {
    let (searches, now) = (Searches::default(), Instant::now());
    let store = |n: usize| searches.store(Some(&n.to_string()), &[], 0..0, HOUR, now);
    assert!((0..=MAX_SEARCHES).all(|n| store(n).is_some()));
    assert_eq!(searches.by_id.lock().unwrap().len(), MAX_SEARCHES);
}
