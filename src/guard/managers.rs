//! What is known about each package manager, in one place. One that isn't here is still seen by
//! what it does: the programs it starts, what they read, and whom they talk to.

/// What a manager runs while it works.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// What strangers wrote, whenever it runs.
    Scripts,
    /// The same, but also a person's own programs, as `uv run` does. Only what a build never has a
    /// reason to do counts against what these started.
    Builds,
}

pub struct Manager {
    /// The names under which its processes show. The kernel keeps 15 bytes of one.
    pub names: &'static [&'static str],
    pub runs: Runs,
    /// Whether what it started may read the sign-in tokens of package sources.
    pub signs_in: bool,
    /// Where it puts packages that are installed for a user or for everyone, with a
    /// `package.json` each. The first folder is the home folder's.
    pub global: &'static [&'static str],
    /// The files of a project that change when it installs there, for those whose packages lie in
    /// `node_modules`.
    pub locks: &'static [&'static str],
}

const fn m(names: &'static [&'static str], runs: Runs) -> Manager {
    Manager { names, runs, signs_in: false, global: &[], locks: &[] }
}

pub const ALL: &[Manager] = &[
    Manager { signs_in: true, global: &[".npm-global/lib/node_modules", ".local/lib/node_modules"], ..m(&["npm"], Runs::Scripts) },
    // What `npx` runs is a package that a person may only have misspelled.
    m(&["npx"], Runs::Scripts),
    Manager { signs_in: true, global: &[".local/share/pnpm/global/5/node_modules"], locks: &["pnpm-lock.yaml"], ..m(&["pnpm"], Runs::Scripts) },
    Manager { signs_in: true, global: &[".config/yarn/global/node_modules"], locks: &["yarn.lock"], ..m(&["yarn"], Runs::Scripts) },
    Manager { signs_in: true, global: &[".bun/install/global/node_modules"], locks: &["bun.lock", "bun.lockb"], ..m(&["bun install", "bun add"], Runs::Scripts) },
    m(&["gem"], Runs::Scripts),
    m(&["build-script", "build_script"], Runs::Scripts),
    Manager { signs_in: true, ..m(&["cargo"], Runs::Builds) },
    // Macros of strangers run inside the compiler.
    m(&["rustc"], Runs::Builds),
    Manager { signs_in: true, ..m(&["pip", "uv"], Runs::Builds) },
    m(&["makepkg", "yay", "paru"], Runs::Builds),
];

/// The names of those that run this kind.
pub fn names(runs: Runs) -> impl Iterator<Item = &'static str> {
    ALL.iter().filter(move |m| m.runs == runs).flat_map(|m| m.names.iter().copied())
}
