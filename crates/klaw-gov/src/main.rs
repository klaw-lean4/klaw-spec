mod commit_check;
mod deps_check;
mod doc_path_check;
mod mention_audit;
mod pr_check;
mod sensitive_scan;
mod supply_chain;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "klaw-gov subcommands: commit-check | pr-check | sensitive-scan | doc-path-check | deps-check | supply-chain-check | mention-audit | sensitive-guard"
        );
        std::process::exit(2);
    }

    let code = match args[0].as_str() {
        "commit-check" => commit_check::run(&args[1..]),
        "pr-check" => pr_check::run(&args[1..]),
        "sensitive-scan" => sensitive_scan::run_scan(&args[1..]),
        "doc-path-check" => doc_path_check::run(),
        "deps-check" => deps_check::run(),
        "supply-chain-check" => supply_chain::run(&args[1..]),
        "mention-audit" => mention_audit::run(&args[1..]),
        "sensitive-guard" => sensitive_scan::run_guard(&args[1..]),
        other => {
            eprintln!("klaw-gov: unknown subcommand `{other}`");
            2
        }
    };
    std::process::exit(code);
}
