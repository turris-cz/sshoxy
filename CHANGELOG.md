# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [0.2.4] - 2026-11-26

### Fixed
- dependencies updates
- avoid panics on missing channel state, propagate upstream auth failure


## [0.2.3] - 2026-02-12

### Fixed
- cleanup after spawned commands
- russh updated to 0.57.0
- migrated to rust 2024 edition


## [0.2.2] - 2025-05-22

### Fixed
- make sure proxy compatible with russh 0.52.1


## [0.2.1] - 2025-03-18

### Fixed
- make sure that russh 0.46.0 is used and include Cargo.lock


## [0.2.0] - 2025-02-19

### Added
- add a command hook to which auth data will be passed to


## [0.1.0] - 2025-02-06

### Added
- initial version of the program
