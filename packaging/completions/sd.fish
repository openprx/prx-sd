# Fish completion for Sylvode SD (sd)
# Place in ~/.config/fish/completions/sd.fish

# Disable file completions by default
complete -c sd -f

# Global options
complete -c sd -l log-level -d 'Logging level' -xa 'trace debug info warn error'
complete -c sd -l data-dir -d 'Base data directory' -rFa '(__fish_complete_directories)'
complete -c sd -l help -d 'Show help'
complete -c sd -l version -d 'Show version'

# Subcommands
complete -c sd -n __fish_use_subcommand -a scan -d 'Scan a file or directory for threats'
complete -c sd -n __fish_use_subcommand -a monitor -d 'Start real-time file system monitoring'
complete -c sd -n __fish_use_subcommand -a quarantine -d 'Manage quarantined files'
complete -c sd -n __fish_use_subcommand -a update -d 'Check for and apply signature updates'
complete -c sd -n __fish_use_subcommand -a config -d 'Manage engine configuration'
complete -c sd -n __fish_use_subcommand -a info -d 'Display engine info'
complete -c sd -n __fish_use_subcommand -a import -d 'Import hash signatures from blocklist'
complete -c sd -n __fish_use_subcommand -a model -d 'Inspect AI model files and repositories statically'
complete -c sd -n __fish_use_subcommand -a recover -d 'Recover files from version stores'
complete -c sd -n __fish_use_subcommand -a shell-hook -d 'Emit or run download-to-shell warning hook'
complete -c sd -n __fish_use_subcommand -a agent -d 'Show protection notices for the current user'
complete -c sd -n __fish_use_subcommand -a doctor -d 'Show read-only runtime health and configuration adoption'
complete -c sd -n __fish_use_subcommand -a changes -d 'Inspect, approve, or revoke Agent & Skill changes'
complete -c sd -n __fish_use_subcommand -a history -d 'Inspect or export read-only operation history'

# scan
complete -c sd -n '__fish_seen_subcommand_from scan' -rF -d 'Path to scan'
complete -c sd -n '__fish_seen_subcommand_from scan' -s r -l recursive -d 'Recurse into subdirectories'
complete -c sd -n '__fish_seen_subcommand_from scan' -l json -d 'Output results as JSON'
complete -c sd -n '__fish_seen_subcommand_from scan' -s t -l threads -d 'Number of scanner threads' -x
complete -c sd -n '__fish_seen_subcommand_from scan' -l auto-quarantine -d 'Automatically quarantine threats'
complete -c sd -n '__fish_seen_subcommand_from scan' -s e -l exclude -d 'Glob patterns to exclude' -x

# monitor
complete -c sd -n '__fish_seen_subcommand_from monitor' -rFa '(__fish_complete_directories)' -d 'Paths to monitor'
complete -c sd -n '__fish_seen_subcommand_from monitor' -l block -d 'Block malicious files before access'
complete -c sd -n '__fish_seen_subcommand_from monitor' -l daemon -d 'Run as background daemon'

# quarantine subcommands
complete -c sd -n '__fish_seen_subcommand_from quarantine; and not __fish_seen_subcommand_from list restore delete delete-all stats' -a list -d 'List quarantined files'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and not __fish_seen_subcommand_from list restore delete delete-all stats' -a restore -d 'Restore a quarantined file'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and not __fish_seen_subcommand_from list restore delete delete-all stats' -a delete -d 'Delete a quarantined file'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and not __fish_seen_subcommand_from list restore delete delete-all stats' -a delete-all -d 'Delete all quarantined files'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and not __fish_seen_subcommand_from list restore delete delete-all stats' -a stats -d 'Show quarantine statistics'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and __fish_seen_subcommand_from restore' -l to -d 'Restore to alternate path' -rFa '(__fish_complete_directories)'
complete -c sd -n '__fish_seen_subcommand_from quarantine; and __fish_seen_subcommand_from delete-all' -l yes -d 'Skip confirmation'

# update
complete -c sd -n '__fish_seen_subcommand_from update' -l check-only -d 'Only check for updates'
complete -c sd -n '__fish_seen_subcommand_from update' -l force -d 'Force re-download'
complete -c sd -n '__fish_seen_subcommand_from update' -l server-url -d 'Override update server URL' -x

# config subcommands
complete -c sd -n '__fish_seen_subcommand_from config; and not __fish_seen_subcommand_from show set reset' -a show -d 'Display current configuration'
complete -c sd -n '__fish_seen_subcommand_from config; and not __fish_seen_subcommand_from show set reset' -a set -d 'Set a configuration key'
complete -c sd -n '__fish_seen_subcommand_from config; and not __fish_seen_subcommand_from show set reset' -a reset -d 'Reset configuration to defaults'
complete -c sd -n '__fish_seen_subcommand_from config; and __fish_seen_subcommand_from set' -xa 'scan.max_file_size scan.threads scan.timeout scan.archives scan.archive_depth scan.heuristic_threshold update_server_url'

# import
complete -c sd -n '__fish_seen_subcommand_from import' -rF -d 'Blocklist file'

# model
complete -c sd -n '__fish_seen_subcommand_from model; and not __fish_seen_subcommand_from scan compare' -a scan -d 'Scan an AI model file or repository'
complete -c sd -n '__fish_seen_subcommand_from model; and not __fish_seen_subcommand_from scan compare' -a compare -d 'Compare a model report against a runtime load plan'
complete -c sd -n '__fish_seen_subcommand_from model; and __fish_seen_subcommand_from scan' -l json -d 'Output sd.model-report/1 JSON'
complete -c sd -n '__fish_seen_subcommand_from model; and __fish_seen_subcommand_from scan' -l profile -d 'Scan budget profile' -xa 'quick standard deep'
complete -c sd -n '__fish_seen_subcommand_from model; and __fish_seen_subcommand_from scan' -l verify-content -d 'Verify full-file digests'
complete -c sd -n '__fish_seen_subcommand_from model; and __fish_seen_subcommand_from compare' -l json -d 'Output comparison JSON'

# doctor
complete -c sd -n '__fish_seen_subcommand_from doctor' -l json -d 'Output health snapshot JSON'

# changes
complete -c sd -n '__fish_seen_subcommand_from changes; and not __fish_seen_subcommand_from list show approve revoke' -a 'list show approve revoke' -d 'Change Center action'
complete -c sd -n '__fish_seen_subcommand_from changes; and __fish_seen_subcommand_from list' -l pending -d 'Show pending items only'
complete -c sd -n '__fish_seen_subcommand_from changes' -l json -d 'Output JSON'

# history
complete -c sd -n '__fish_seen_subcommand_from history; and not __fish_seen_subcommand_from show export' -a 'show export' -d 'History action'
complete -c sd -n '__fish_seen_subcommand_from history; and __fish_seen_subcommand_from show' -l json -d 'Output JSON'
complete -c sd -n '__fish_seen_subcommand_from history; and __fish_seen_subcommand_from export' -l redacted -d 'Redact paths and tokens'

# recover
complete -c sd -n '__fish_seen_subcommand_from recover' -l list -d 'List recoverable trees'
complete -c sd -n '__fish_seen_subcommand_from recover' -l dry-run -d 'Show recovery plan without changing files'
complete -c sd -n '__fish_seen_subcommand_from recover' -l json -d 'Output JSON'

# shell-hook
complete -c sd -n '__fish_seen_subcommand_from shell-hook; and not __fish_seen_subcommand_from bash zsh check' -a 'bash zsh check' -d 'Shell hook action'

# agent
complete -c sd -n '__fish_seen_subcommand_from agent' -l list -d 'List recent protection notices'
