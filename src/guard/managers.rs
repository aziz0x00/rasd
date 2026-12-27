#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    Scripts,
    Builds,
}

pub struct Manager {
    pub names: &'static [&'static str],
    pub runs: Runs,
    pub signs_in: bool,
    pub global: &'static [&'static str],
    pub locks: &'static [&'static str],
}

const fn m(names: &'static [&'static str], runs: Runs) -> Manager {
    Manager { names, runs, signs_in: false, global: &[], locks: &[] }
}

pub const ALL: &[Manager] = &[
    Manager { signs_in: true, global: &[".npm-global/lib/node_modules", ".local/lib/node_modules"], ..m(&["npm"], Runs::Scripts) },
    m(&["npx"], Runs::Scripts),
    Manager { signs_in: true, global: &[".local/share/pnpm/global/5/node_modules"], locks: &["pnpm-lock.yaml"], ..m(&["pnpm"], Runs::Scripts) },
    Manager { signs_in: true, global: &[".config/yarn/global/node_modules"], locks: &["yarn.lock"], ..m(&["yarn"], Runs::Scripts) },
    Manager { signs_in: true, global: &[".bun/install/global/node_modules"], locks: &["bun.lock", "bun.lockb"], ..m(&["bun install", "bun add"], Runs::Scripts) },
    m(&["gem"], Runs::Scripts),
    m(&["build-script", "build_script"], Runs::Scripts),
    Manager { signs_in: true, ..m(&["cargo"], Runs::Builds) },
    m(&["rustc"], Runs::Builds),
    Manager { signs_in: true, ..m(&["pip", "uv"], Runs::Builds) },
    m(&["makepkg", "yay", "paru"], Runs::Builds),
];

pub fn names(runs: Runs) -> impl Iterator<Item = &'static str> {
    ALL.iter().filter(move |m| m.runs == runs).flat_map(|m| m.names.iter().copied())
}
