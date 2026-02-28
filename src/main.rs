use clap::Parser;
use ed25519_dalek::SigningKey;
use regex::Regex;
use std::time::Instant;
use std::{process, thread};
use stellar_vanity::vanity_key::{
    check_public_key_literal_bytes, deserialize_private_key, deserialize_public_key, find_parallel,
};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Desired address suffix
    #[arg(long)]
    postfix: Option<String>,

    /// Desired address prefix
    #[arg(long)]
    prefix: Option<String>,

    /// Number of threads to use for searching
    #[arg(short = 'c', default_value = "0")]
    threads_count: usize,
}

#[derive(Clone)]
enum PatternMode {
    Literal(Vec<u8>),
    Regex(Regex),
}

impl PatternMode {
    fn new(pattern: Option<String>, prefix: bool) -> Result<Option<Self>, regex::Error> {
        let Some(pattern) = pattern else {
            return Ok(None);
        };

        let pattern = pattern.to_uppercase();
        if is_regex_pattern(&pattern) {
            let anchored = if prefix {
                format!("^{pattern}")
            } else {
                format!("{pattern}$")
            };
            Ok(Some(Self::Regex(Regex::new(&anchored)?)))
        } else {
            Ok(Some(Self::Literal(pattern.into_bytes())))
        }
    }
}

#[derive(Clone)]
struct SearchMatcher {
    prefix_literal: Option<Vec<u8>>,
    postfix_literal: Option<Vec<u8>>,
    prefix_regex: Option<Regex>,
    postfix_regex: Option<Regex>,
    uses_regex: bool,
}

impl SearchMatcher {
    fn new(prefix: Option<String>, postfix: Option<String>) -> Result<Self, regex::Error> {
        let prefix_mode = PatternMode::new(prefix, true)?;
        let postfix_mode = PatternMode::new(postfix, false)?;

        let (prefix_literal, prefix_regex) = match prefix_mode {
            Some(PatternMode::Literal(literal)) => (Some(literal), None),
            Some(PatternMode::Regex(regex)) => (None, Some(regex)),
            None => (None, None),
        };

        let (postfix_literal, postfix_regex) = match postfix_mode {
            Some(PatternMode::Literal(literal)) => (Some(literal), None),
            Some(PatternMode::Regex(regex)) => (None, Some(regex)),
            None => (None, None),
        };

        Ok(Self {
            uses_regex: prefix_regex.is_some() || postfix_regex.is_some(),
            prefix_literal,
            postfix_literal,
            prefix_regex,
            postfix_regex,
        })
    }

    fn matches(&self, signing_key: &SigningKey) -> bool {
        if !self.uses_regex {
            return check_public_key_literal_bytes(
                signing_key,
                self.prefix_literal.as_deref(),
                self.postfix_literal.as_deref(),
            );
        }

        let mut public_key: Option<String> = None;

        if let Some(prefix) = self.prefix_literal.as_deref() {
            let public_key = public_key.get_or_insert_with(|| deserialize_public_key(signing_key));
            if !public_key.as_bytes()[2..].starts_with(prefix) {
                return false;
            }
        }

        if let Some(prefix_regex) = &self.prefix_regex {
            let public_key = public_key.get_or_insert_with(|| deserialize_public_key(signing_key));
            if !prefix_regex.is_match(&public_key[2..]) {
                return false;
            }
        }

        if let Some(postfix) = self.postfix_literal.as_deref() {
            let public_key = public_key.get_or_insert_with(|| deserialize_public_key(signing_key));
            if !public_key.as_bytes().ends_with(postfix) {
                return false;
            }
        }

        if let Some(postfix_regex) = &self.postfix_regex {
            let public_key = public_key.get_or_insert_with(|| deserialize_public_key(signing_key));
            if !postfix_regex.is_match(public_key) {
                return false;
            }
        }

        true
    }
}

fn is_regex_pattern(pattern: &str) -> bool {
    pattern.chars().any(|ch| {
        matches!(
            ch,
            '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        )
    })
}

fn main() {
    let args = Args::parse();

    if args.prefix.is_none() && args.postfix.is_none() {
        eprintln!("Either --prefix or --postfix must be provided.");
        process::exit(2);
    }

    let threads_count = if args.threads_count == 0 {
        thread::available_parallelism()
            .map(|parallelism| parallelism.get())
            .unwrap_or(1)
    } else {
        args.threads_count
    };

    let matcher = SearchMatcher::new(args.prefix, args.postfix).unwrap_or_else(|err| {
        eprintln!("Invalid regex pattern: {err}");
        process::exit(2);
    });

    if threads_count == 1 {
        println!("\nSEARCHING INITIATED");
    } else {
        println!("\nSEARCHING INITIATED USING {} THREADS", threads_count);
    }

    let start = Instant::now();

    let keypair = find_parallel(threads_count, |key| matcher.matches(key));

    let duration = start.elapsed();

    let public_key = deserialize_public_key(&keypair);
    let private_key = deserialize_private_key(&keypair);

    println!(
        "\nSUCCESS!\nPublic Key: {:?}\nSecret Key: {:?}\n\nFound in {:?}",
        public_key, private_key, duration
    );
}
