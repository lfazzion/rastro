//! Command line. Without arguments the window opens; commands print the answer and end, so a
//! terminal or an agent can use the same executable. Answers are short on purpose: totals first,
//! then the largest items, because every line costs an agent tokens.

mod caches;
mod command_path;
mod commands;
mod duplicates;
mod history;
mod output;
mod registry;
mod remove;
mod uninstall;

use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

/// Given to the window process started by `console::relaunch_window`, so it does not start
/// another one.
pub const WINDOW_ARG: &str = "--janela";

/// Default reuse window (10 min) for saved disk maps in `disco` and `duplicados`.
const DEFAULT_DISK_MAX_AGE: u64 = 10 * 60;

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Launch {
    /// `relaunched`: this process was started by another Rastro to hold the window.
    Window { relaunched: bool },
    Run(Command, Options),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Version,
    Help,
    Programs,
    Leftovers,
    /// Safe caches, Windows Recycle Bin, and Downloads diagnostic.
    Caches,
    /// Without folders, lists the drives.
    Disk(Vec<PathBuf>),
    /// First step of a removal: checks the paths and saves a plan.
    Remove(Vec<PathBuf>),
    /// Second step: sends the plan with this id to the Recycle Bin.
    Confirm(String),
    Registry,
    /// First step of HKCU-only dead registry reference cleanup.
    CleanRegistryHkcu,
    /// Second step: backs up and cleans the planned HKCU dead registry references.
    ConfirmRegistry(String),
    /// Without folders, the fixed drives.
    Duplicates(Vec<PathBuf>),
    Analyze(String),
    /// Saves the analysis and opens the official uninstaller.
    Uninstall(String),
    /// After the uninstaller: what the program left behind.
    CheckUninstall(String),
    /// Recent removals (`limpeza-*.json`) and saved audits (`auditorias/`).
    History,
    /// Fast one-call overview of drives, top programs, and recent activity.
    Summary,
    /// Puts a copy of the program in the user's `PATH`.
    AddToPath,
    /// Takes back what `AddToPath` did.
    RemoveFromPath,
    /// The command line is wrong; the text says why.
    Usage(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Size,
    Name,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub json: bool,
    /// Explicit rows shown (`Some(0)` shows all); commands pick their own default when `None`.
    pub limit: Option<usize>,
    pub search: Option<String>,
    /// Origin filter for `registro --origem`.
    pub origin: Option<String>,
    /// File extensions for `disco --ext` (lowercase, without leading dot).
    pub exts: Vec<String>,
    /// `disco --mais-antigo-que`: only what no one changed in this many days.
    pub older_than_days: Option<u64>,
    /// Exact folder names for `disco --pastas`.
    pub folder_names: Vec<String>,
    /// Exact uninstall key for `analisar --chave` / `desinstalar --chave`.
    pub key: Option<String>,
    pub order: Order,
    pub system: bool,
    pub fast: bool,
    /// Levels of folders in `disco --profundidade`; asked for, they show even next to other lists.
    pub depth: Option<usize>,
    pub files: bool,
    pub kinds: bool,
    /// Explicit seconds a saved disk map stays good; commands choose their own default when `None`.
    pub max_age: Option<u64>,
    pub refresh: bool,
    pub include_saves: bool,
    /// Pure dry-run for `--so-verificar`: validates without saving a plan file.
    pub dry_run: bool,
    /// Read newline-separated paths from stdin in `remover --stdin`.
    pub stdin: bool,
    /// `remover --conteudo`: what is inside each folder, not the folder.
    pub contents: bool,
    /// After-uninstall audit target (file path or program name) for `remover --depois ALVO`.
    pub after_audit: Option<String>,
    /// Duplicates also among program and AppData files.
    pub technical: bool,
    /// Prepare a removal plan for recommended duplicate copies (`duplicados --preparar-remocao`).
    pub prepare_remove: bool,
    /// Minimum size in MB for `duplicados` (default 1) or `disco` file search.
    pub min_mb: Option<u64>,
    pub check: bool,
    /// Wait for the official uninstaller to finish and run post-uninstall check (`desinstalar --aguardar`).
    pub wait: bool,
    /// Explicit timeout in seconds for `desinstalar --aguardar` (default 300, max 3600).
    pub timeout_secs: Option<u64>,
}

impl Options {
    pub fn max_age_or(&self, default: u64) -> u64 {
        self.max_age.unwrap_or(default)
    }

    pub fn limit_or(&self, default: usize) -> usize {
        self.limit.unwrap_or(default)
    }

    pub fn levels(&self) -> usize {
        self.depth.unwrap_or(1)
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            json: false,
            limit: None,
            search: None,
            origin: None,
            exts: Vec::new(),
            older_than_days: None,
            folder_names: Vec::new(),
            key: None,
            order: Order::Size,
            system: false,
            fast: false,
            depth: None,
            files: false,
            kinds: false,
            max_age: None,
            refresh: false,
            include_saves: false,
            dry_run: false,
            stdin: false,
            contents: false,
            after_audit: None,
            technical: false,
            prepare_remove: false,
            min_mb: None,
            check: false,
            wait: false,
            timeout_secs: None,
        }
    }
}

const COMMANDS: &str =
    "resumo, programas, sobras, caches, disco, duplicados, registro, analisar, desinstalar, remover, historico, instalar-comando, ajuda";

pub fn parse(args: &[OsString]) -> Launch {
    parse_with(args, crate::console::someone_waits())
}

fn has_json_flag(args: &[OsString]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--json" {
            return true;
        }
    }
    false
}

fn is_help_flag(arg: &OsStr) -> bool {
    matches!(arg.to_str(), Some("--ajuda" | "--help" | "-h" | "/?"))
}

fn parse_with(args: &[OsString], someone_waits: bool) -> Launch {
    if args.is_empty() {
        return Launch::Window { relaunched: false };
    }
    if args[0] == WINDOW_ARG {
        return Launch::Window { relaunched: true };
    }
    let json = has_json_flag(args);
    let usage = |text: String| {
        Launch::Run(
            Command::Usage(text),
            Options {
                json,
                ..Options::default()
            },
        )
    };

    // Accept leading `--json` before the subcommand.
    let mut leading_json = false;
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if arg == "--json" {
            leading_json = true;
            idx += 1;
        } else {
            break;
        }
    }
    let Some(first) = args.get(idx) else {
        return usage(format!("Informe um comando. Comandos: {COMMANDS}."));
    };
    let rest = &args[idx + 1..];

    let command = match first.to_str() {
        Some("--versao" | "--versão" | "--version" | "-V") => {
            for arg in rest {
                if arg == "--json" {
                    continue;
                }
                if is_help_flag(arg) {
                    return Launch::Run(
                        Command::Help,
                        Options {
                            json,
                            ..Options::default()
                        },
                    );
                }
                return usage(format!(
                    "Opção desconhecida para --versao: {}.",
                    arg.to_string_lossy()
                ));
            }
            return Launch::Run(
                Command::Version,
                Options {
                    json,
                    ..Options::default()
                },
            );
        }
        Some("ajuda" | "--ajuda" | "--help" | "-h" | "/?") => {
            return Launch::Run(
                Command::Help,
                Options {
                    json,
                    ..Options::default()
                },
            );
        }
        Some("programas") => Command::Programs,
        Some("sobras") => Command::Leftovers,
        Some("caches") => Command::Caches,
        Some("disco") => Command::Disk(Vec::new()),
        Some("remover") => Command::Remove(Vec::new()),
        Some("registro") => Command::Registry,
        Some("duplicados") => Command::Duplicates(Vec::new()),
        Some("analisar") => Command::Analyze(String::new()),
        Some("desinstalar") => Command::Uninstall(String::new()),
        Some("historico" | "histórico") => Command::History,
        Some("resumo") => Command::Summary,
        Some("instalar-comando") => Command::AddToPath,
        // A file or folder dropped on the executable from Explorer opens the window; when a
        // terminal or agent is waiting on output, treat unknown words as a usage error.
        _ if !leading_json && !someone_waits && !starts_like_option(first) && Path::new(first).exists() => {
            return Launch::Window { relaunched: false };
        }
        _ => {
            return usage(format!(
                "Comando desconhecido: {}. Comandos: {COMMANDS}.",
                first.to_string_lossy()
            ));
        }
    };
    match parse_options(command, rest, leading_json) {
        Ok((command, options)) => Launch::Run(command, options),
        Err(text) => usage(text),
    }
}

fn parse_options(
    mut command: Command,
    args: &[OsString],
    initial_json: bool,
) -> Result<(Command, Options), String> {
    let mut options = Options {
        json: initial_json,
        ..Options::default()
    };
    let name = match &command {
        Command::Programs => "programas",
        Command::Leftovers => "sobras",
        Command::Caches => "caches",
        Command::Remove(_) => "remover",
        Command::Registry => "registro",
        Command::Duplicates(_) => "duplicados",
        Command::Analyze(_) => "analisar",
        Command::Uninstall(_) => "desinstalar",
        Command::History => "historico",
        Command::Summary => "resumo",
        Command::AddToPath | Command::RemoveFromPath => "instalar-comando",
        _ => "disco",
    };
    let mut after_sep = false;
    let mut clean_hkcu = false;
    let mut confirm_reg: Option<String> = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let arg = arg
            .to_str()
            .ok_or_else(|| format!("Argumento ilegível em {name}."))?;
        if !after_sep && arg == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && matches!(arg, "-h" | "--help" | "--ajuda" | "/?") {
            return Ok((Command::Help, options));
        }

        let disk = matches!(command, Command::Disk(_));
        let programs = command == Command::Programs;
        let leftovers = command == Command::Leftovers;
        let caches = command == Command::Caches;
        let registry = command == Command::Registry;
        let remove = matches!(command, Command::Remove(_));
        let duplicates = matches!(command, Command::Duplicates(_));
        let named = matches!(command, Command::Analyze(_) | Command::Uninstall(_));
        let summary = command == Command::Summary;
        let uses_max_age =
            disk || duplicates || programs || named || summary || leftovers || caches;
        let uses_refresh = disk || duplicates || programs || named || leftovers;
        let has_limit = matches!(
            command,
            Command::Programs
                | Command::Leftovers
                | Command::Caches
                | Command::Disk(_)
                | Command::Duplicates(_)
                | Command::Registry
                | Command::Analyze(_)
                | Command::Uninstall(_)
                | Command::History
                | Command::Remove(_)
        );

        if after_sep {
            match &mut command {
                Command::Duplicates(folders) | Command::Disk(folders) => folders.push(path_arg(arg)),
                Command::Analyze(program) | Command::Uninstall(program) => {
                    if !program.is_empty() {
                        program.push(' ');
                    }
                    program.push_str(arg);
                }
                Command::Remove(paths) => paths.push(path_arg(arg)),
                _ => return Err(format!("Argumento inesperado para {name}: {arg}.")),
            }
            continue;
        }

        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (arg, None),
        };
        // The next argument, unless it is another option: `remover --confirmar --json` must not
        // take `--json` as the plan. A value starting with `--` goes as `--opcao=VALOR`.
        let mut value = || {
            if let Some(text) = inline.clone() {
                return Ok(text);
            }
            match rest.as_slice().first().and_then(|v| v.to_str()) {
                Some(next) if next.starts_with("--") => Err(format!(
                    "{flag} precisa de um valor, não da opção {next}. Um valor que começa com -- vai como {flag}=VALOR."
                )),
                Some(next) => {
                    let text = next.to_owned();
                    rest.next();
                    Ok(text)
                }
                None => Err(format!("{flag} precisa de um valor.")),
            }
        };
        let number = |text: String| {
            text.parse::<usize>()
                .map_err(|_| format!("{flag} espera um número, não \"{text}\"."))
        };

        match flag {
            "--json" => options.json = true,
            "--desfazer" if command == Command::AddToPath => command = Command::RemoveFromPath,
            "--limite" if has_limit => options.limit = Some(number(value()?)?),
            "--busca" if programs || registry || disk => {
                options.search = Some(value()?);
            }
            "--origem" if registry => {
                let origin = value()?;
                if origin.trim().is_empty() {
                    return Err("--origem precisa de um texto.".into());
                }
                options.origin = Some(origin);
            }
            "--limpar-hkcu" if registry => clean_hkcu = true,
            "--confirmar-registro" if registry && confirm_reg.is_none() => {
                confirm_reg = Some(value()?);
            }
            "--ext" if disk => {
                let raw = value()?;
                for part in name_list(flag, &raw, rest.as_slice().first())? {
                    let ext = part.trim_start_matches('.').to_ascii_lowercase();
                    if !ext.is_empty() && !options.exts.contains(&ext) {
                        options.exts.push(ext);
                    }
                }
                if options.exts.is_empty() {
                    return Err("--ext precisa de ao menos uma extensão, como --ext log,tmp.".into());
                }
            }
            "--chave" if named => {
                let key = value()?;
                if key.trim().is_empty() {
                    return Err("--chave precisa de um valor.".into());
                }
                options.key = Some(key);
            }
            "--ordem" if programs => {
                options.order = match value()?.as_str() {
                    "tamanho" => Order::Size,
                    "nome" => Order::Name,
                    other => return Err(format!("--ordem aceita tamanho ou nome, não \"{other}\".")),
                }
            }
            "--sistema" if programs => options.system = true,
            "--rapido" | "--rápido" if programs => options.fast = true,
            "--profundidade" if disk => {
                let d = number(value()?)?;
                if !(1..=10).contains(&d) {
                    return Err("--profundidade deve ser entre 1 e 10.".into());
                }
                options.depth = Some(d);
            }
            "--arquivos" if disk => options.files = true,
            "--mais-antigo-que" if disk => {
                options.older_than_days = Some(number(value()?)?.max(1) as u64);
            }
            "--pastas" if disk => {
                let raw = value()?;
                for name in name_list(flag, &raw, rest.as_slice().first())? {
                    if name.contains(['\\', '/', ':']) {
                        return Err(format!(
                            "--pastas espera nomes de pastas, como --pastas build,target, não o caminho \"{name}\"."
                        ));
                    }
                    options.folder_names.push(name.to_owned());
                }
                if options.folder_names.is_empty() {
                    return Err("--pastas precisa de ao menos um nome, como --pastas build,target.".into());
                }
            }
            "--tipos" if disk => options.kinds = true,
            "--max-idade" if uses_max_age => {
                options.max_age = Some((number(value()?)? as u64).saturating_mul(60));
            }
            "--atualizar" if uses_refresh => options.refresh = true,
            "--min-mb" if duplicates => options.min_mb = Some(number(value()?)?.max(1) as u64),
            "--min-mb" if disk => options.min_mb = Some(number(value()?)? as u64),
            "--tecnicos" | "--técnicos" if duplicates => options.technical = true,
            "--preparar-remocao" | "--preparar-remoção" if duplicates => {
                options.prepare_remove = true;
            }
            "--conferir" if matches!(command, Command::Uninstall(_)) => options.check = true,
            "--aguardar" if matches!(command, Command::Uninstall(_)) => options.wait = true,
            "--timeout" if matches!(command, Command::Uninstall(_)) => {
                let text = value()?;
                let secs = text
                    .parse::<u64>()
                    .map_err(|_| format!("--timeout espera um número em segundos, não \"{text}\"."))?;
                if !(1..=3_600).contains(&secs) {
                    return Err("--timeout deve ser entre 1 e 3600 segundos.".into());
                }
                options.timeout_secs = Some(secs);
            }
            _ if (duplicates || disk) && !arg.starts_with("--") => {
                if let Command::Duplicates(folders) | Command::Disk(folders) = &mut command {
                    folders.push(path_arg(arg));
                }
            }
            // A name with spaces typed without quotes still reads as one name.
            _ if named && !arg.starts_with("--") => {
                if let Command::Analyze(program) | Command::Uninstall(program) = &mut command {
                    if !program.is_empty() {
                        program.push(' ');
                    }
                    program.push_str(arg);
                }
            }
            "--incluir-saves" if remove || duplicates => options.include_saves = true,
            "--so-verificar" | "--só-verificar" if remove || duplicates || registry => {
                options.dry_run = true;
            }
            "--stdin" if remove => options.stdin = true,
            "--conteudo" | "--conteúdo" if remove => options.contents = true,
            "--depois" if remove => {
                let target = value()?;
                if target.trim().is_empty() {
                    return Err("--depois precisa de um programa ou arquivo de auditoria.".into());
                }
                options.after_audit = Some(target);
            }
            "--confirmar"
                if command == Command::Remove(Vec::new())
                    && !options.include_saves
                    && !options.dry_run
                    && !options.stdin
                    && !options.contents
                    && options.after_audit.is_none() =>
            {
                command = Command::Confirm(value()?);
            }
            _ if remove && !arg.starts_with("--") => {
                if let Command::Remove(paths) = &mut command {
                    paths.push(path_arg(arg));
                }
            }
            _ => return Err(format!("Opção desconhecida para {name}: {arg}.")),
        }
    }
    if command == Command::Registry {
        if let Some(id) = confirm_reg {
            if clean_hkcu
                || options.search.is_some()
                || options.origin.is_some()
                || options.dry_run
                || options.limit.is_some()
            {
                return Err(
                    "--confirmar-registro não pode ser combinado com --limpar-hkcu, --busca, --origem, --so-verificar ou --limite."
                        .into(),
                );
            }
            command = Command::ConfirmRegistry(id);
        } else if clean_hkcu {
            if options.search.is_some() {
                return Err("--limpar-hkcu não pode ser combinado com --busca.".into());
            }
            command = Command::CleanRegistryHkcu;
        } else {
            if options.dry_run {
                return Err("--so-verificar em registro exige --limpar-hkcu.".into());
            }
            if options.search.is_some() && options.origin.is_some() {
                return Err("--origem não pode ser combinado com --busca.".into());
            }
        }
    }
    if !options.folder_names.is_empty() && (options.search.is_some() || !options.exts.is_empty()) {
        return Err("--pastas não pode ser combinado com --busca ou --ext, que procuram arquivos.".into());
    }
    if matches!(command, Command::Duplicates(_))
        && !options.prepare_remove
        && (options.dry_run || options.include_saves)
    {
        return Err(
            "--so-verificar e --incluir-saves em duplicados exigem --preparar-remocao.".into(),
        );
    }
    if matches!(command, Command::Uninstall(_)) {
        if options.check && (options.wait || options.timeout_secs.is_some()) {
            return Err("--aguardar e --timeout não podem ser combinados com --conferir.".into());
        }
        if options.timeout_secs.is_some() && !options.wait {
            return Err("--timeout exige --aguardar.".into());
        }
    }
    match command {
        Command::Remove(paths) if paths.is_empty() && !options.stdin => {
            Err("Diga o que remover: Rastro.exe remover CAMINHO..., --stdin ou --confirmar ID.".into())
        }
        Command::Analyze(program) | Command::Uninstall(program)
            if program.is_empty() && options.key.as_deref().is_none_or(|k| k.trim().is_empty()) =>
        {
            Err(format!("Diga o nome do programa ou --chave: Rastro.exe {name} \"Nome do Programa\"."))
        }
        Command::Uninstall(program) if options.check => Ok((Command::CheckUninstall(program), options)),
        command => Ok((command, options)),
    }
}

/// A path as typed. `"C:\pasta\"` reaches the program as `C:\pasta"`: a backslash before the closing
/// quote escapes it, an old rule of Windows. No Windows path has quotes, so they are dropped.
fn path_arg(arg: &str) -> PathBuf {
    PathBuf::from(arg.replace('"', "").trim())
}

/// The names in `raw`, separated by commas. PowerShell turns `build, target` into two arguments,
/// without the comma, and the second would be measured as a folder in silence: a bare name right
/// after the list is refused, and a folder there goes as `.\nome`.
fn name_list<'a>(flag: &str, raw: &'a str, next: Option<&OsString>) -> Result<Vec<&'a str>, String> {
    let separators = [',', ';'];
    let loose = next
        .and_then(|next| next.to_str())
        .filter(|next| !next.starts_with('-') && !matches!(*next, "." | "..") && !next.contains(['\\', '/', ':']));
    if let Some(next) = loose {
        let first = raw.trim_end_matches(separators);
        let second = next.trim_matches(separators);
        return Err(format!(
            "Depois de {flag} {raw} veio \"{next}\". Para vários nomes, escreva sem espaço: {flag} {first},{second}. Para a pasta, use .\\{second}."
        ));
    }
    Ok(raw.split(separators).map(str::trim).filter(|name| !name.is_empty()).collect())
}

fn starts_like_option(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|s| s.starts_with('-') || s.starts_with('/'))
}

const HELP: &str = r#"Rastro {version}: encontra e remove sobras de programas desinstalados.

Uso: Rastro.exe [comando] [opções]. Sem comando, abre a janela.

Consultas (nada é removido):
  resumo               unidades, maiores programas e histórico recente
  programas            programas instalados, do maior para o menor
  sobras               pastas deixadas por programas desinstalados
  caches               caches, Lixeira e Downloads, e como limpar
  disco [PASTA..]      espaço ocupado; sem PASTA, lista unidades
  duplicados [PASTA..] arquivos iguais (SHA-256); sem PASTA, unidades fixas
  registro             referências mortas (ou --busca / --origem TEXTO)
  analisar PROGRAMA    o que um programa tem no disco e no Registro
  historico            remoções registradas e auditorias salvas

Desinstalar e limpar Registro (HKCU):
  desinstalar PROGRAMA               salva análise e abre o desinstalador oficial
  desinstalar PROGRAMA --aguardar    espera desinstalar e lista o que ficou
  desinstalar PROGRAMA --conferir    depois dele, compara e lista o que ficou
  registro --limpar-hkcu             salva plano HKCU (com backup)
  registro --confirmar-registro ID   aplica o plano HKCU (15 min, uma vez)

Remoção (sempre para a Lixeira, em duas etapas):
  remover CAMINHO...      valida cada item e salva um plano, sem remover nada
  remover --conteudo PASTA  o mesmo para o conteúdo (ex.: Temp)
  remover --confirmar ID  revalida tudo e envia para a Lixeira (15 min, uma vez)
  Recusa pastas do Windows, apps instalados e itens alterados.
  O espaço só volta quando a Lixeira é esvaziada.

  instalar-comando [--desfazer]  copia o Rastro para uma pasta fixa no PATH do usuário
  ajuda | --versao        esta ajuda ou a versão

Opções:
  --json                  JSON ASCII (em qualquer posição, erros inclusive)
  --limite N              itens mostrados (padrão 20; 10 em duplicados; 0 = todos)
  --                      fim das opções; valor que começa com --: --opcao=VALOR
  programas:    --busca TEXTO  --ordem tamanho|nome  --sistema  --rapido  --max-idade MIN  --atualizar
  sobras:       --max-idade MIN (padrão 30)  --atualizar
  caches:       --max-idade MIN (padrão 30)
  disco:        --profundidade 1..10  --arquivos  --tipos  --busca TEXTO  --ext EXT,EXT  --min-mb N
                --pastas NOME,NOME  --mais-antigo-que DIAS  --max-idade MIN (padrão 10)  --atualizar
  duplicados:   --min-mb N (padrão 1)  --tecnicos  --preparar-remocao [--so-verificar] [--incluir-saves]
                --max-idade MIN (padrão 10)  --atualizar
  registro:     --busca TEXTO  --origem TEXTO  --limpar-hkcu [--so-verificar]  --confirmar-registro ID
  analisar/desinstalar: --chave CHAVE  --max-idade MIN (padrão 30)  --atualizar
  desinstalar:  --conferir | --aguardar [--timeout SEG (padrão 300, máx 3600)]
  remover:      --conteudo  --depois ALVO  --incluir-saves  --so-verificar  --stdin  --limite N
  resumo:       --max-idade MIN (padrão: qualquer idade)

Exemplos:
  Rastro.exe resumo --json
  Rastro.exe disco C:\ --ext log,tmp --min-mb 50
  Rastro.exe remover --so-verificar "C:\Jogos\Jogo Antigo"

Saída: 0 certo, 1 erro, 2 uso inválido, 3 parte do plano foi removida.
"#;

/// Runs `command` and returns the exit code: 0 done, 1 the answer could not be found, 2 the
/// command line is wrong, 3 a removal went only in part.
pub fn run(command: &Command, options: &Options) -> i32 {
    let version = env!("CARGO_PKG_VERSION");
    let finish = |(text, code): (String, i32)| {
        // Failures go to stderr, except in JSON, which is always written to stdout.
        if (code == 1 || code == 2) && !options.json {
            output::error(text.trim_end());
        } else {
            output::print(&text);
        }
        code
    };
    let result: Result<String, output::CliError> = match command {
        Command::Version => Ok(if options.json {
            output::json(&serde_json::json!({"versao": version}))
        } else {
            format!("Rastro {version}\n")
        }),
        Command::Help => Ok(HELP.replace("{version}", version)),
        Command::Usage(text) => {
            if options.json {
                output::print(&output::json_error("uso_invalido", text, None));
            } else {
                output::error(&format!("{text}\nUse Rastro.exe ajuda."));
            }
            return 2;
        }
        Command::Remove(paths) => return finish(remove::plan(paths, options)),
        Command::Confirm(id) => return finish(remove::confirm(id, options)),
        Command::CleanRegistryHkcu => return finish(registry::plan_hkcu(options)),
        Command::ConfirmRegistry(id) => return finish(registry::confirm_hkcu(id, options)),
        Command::Duplicates(folders) => return finish(duplicates::duplicates(folders, options)),
        Command::CheckUninstall(program) => return finish(uninstall::check(program, options)),
        Command::Programs => commands::programs(options),
        Command::Leftovers => commands::leftovers(options),
        Command::Caches => caches::caches(options),
        Command::Disk(folders) => commands::disk(folders, options),
        Command::Registry => registry::registry(options),
        Command::Analyze(program) => uninstall::analyze(program, options),
        Command::Uninstall(program) => uninstall::uninstall(program, options),
        Command::History => history::history(options),
        Command::Summary => commands::summary(options),
        Command::AddToPath => command_path::install(options),
        Command::RemoveFromPath => command_path::uninstall(options),
    };
    match result {
        Ok(text) => {
            output::print(&text);
            0
        }
        Err(err) => {
            let code = if err.code == "uso_invalido" { 2 } else { 1 };
            if options.json {
                output::print(&err.into_json());
            } else {
                output::error(&err.message);
            }
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch_with(args: &[&str], someone_waits: bool) -> Launch {
        parse_with(&args.iter().map(OsString::from).collect::<Vec<_>>(), someone_waits)
    }

    fn launch(args: &[&str]) -> Launch {
        launch_with(args, true)
    }

    fn usage(args: &[&str]) -> bool {
        matches!(launch(args), Launch::Run(Command::Usage(_), _))
    }

    #[test]
    fn no_arguments_open_the_window() {
        assert_eq!(launch(&[]), Launch::Window { relaunched: false });
        assert_eq!(launch(&[WINDOW_ARG]), Launch::Window { relaunched: true });
    }

    #[test]
    fn version_and_help_are_commands() {
        for arg in ["--versao", "--versão", "--version", "-V"] {
            assert_eq!(launch(&[arg]), Launch::Run(Command::Version, Options::default()), "{arg}");
        }
        for arg in ["ajuda", "--ajuda", "--help", "-h", "/?"] {
            assert_eq!(launch(&[arg]), Launch::Run(Command::Help, Options::default()), "{arg}");
        }
        // `--json` works before or after `--versao`.
        let expected_json_ver = Launch::Run(
            Command::Version,
            Options {
                json: true,
                ..Options::default()
            },
        );
        assert_eq!(launch(&["--versao", "--json"]), expected_json_ver);
        assert_eq!(launch(&["--json", "--versao"]), expected_json_ver);
        assert!(usage(&["--versao", "--bogus"]));
        // Help flags work after any subcommand.
        for args in [
            &["programas", "--help"][..],
            &["remover", "-h"][..],
            &["disco", r"C:\", "--ajuda"][..],
            &["analisar", "/?"][..],
        ] {
            assert!(matches!(launch(args), Launch::Run(Command::Help, _)), "{args:?}");
        }
    }

    #[test]
    fn a_dropped_path_opens_the_window_and_anything_else_is_an_error() {
        let here = std::env::current_dir().unwrap();
        let here_str = here.to_str().unwrap();
        // Explorer drag-and-drop (no terminal waiting) opens the window.
        assert_eq!(launch_with(&[here_str], false), Launch::Window { relaunched: false });
        // Terminal or agent waiting gets a proper usage error (exit 2), never silently opens GUI.
        assert!(matches!(launch_with(&[here_str], true), Launch::Run(Command::Usage(_), _)));
        assert!(usage(&["programs"]));
        assert!(usage(&["--sem-isso"]));
        assert_eq!(run(&Command::Usage("x".into()), &Options::default()), 2);
        assert_eq!(
            run(
                &Command::Usage("x".into()),
                &Options {
                    json: true,
                    ..Options::default()
                }
            ),
            2
        );
    }

    #[test]
    fn json_flag_works_anywhere_including_usage_errors() {
        let Launch::Run(Command::Disk(folders), options) = launch(&["--json", "disco"]) else {
            panic!("--json disco");
        };
        assert!(folders.is_empty());
        assert!(options.json);

        for args in [
            &["--json"][..],
            &["foo", "--json"][..],
            &["--json", "foo"][..],
            &["programas", "--bogus", "--json"][..],
        ] {
            let Launch::Run(Command::Usage(_), options) = launch(args) else {
                panic!("expected Usage for {args:?}");
            };
            assert!(options.json, "expected json=true for {args:?}");
        }
    }

    #[test]
    fn end_of_options_separator_allows_dash_prefixed_arguments() {
        let Launch::Run(Command::Remove(paths), _) = launch(&["remover", "--", "--estranho.txt"])
        else {
            panic!("remover --");
        };
        assert_eq!(paths, [PathBuf::from("--estranho.txt")]);

        let Launch::Run(Command::Disk(folders), _) = launch(&["disco", "--", "--pasta"]) else {
            panic!("disco --");
        };
        assert_eq!(folders, [PathBuf::from("--pasta")]);

        let Launch::Run(Command::Analyze(name), _) = launch(&["analisar", "--", "--app"]) else {
            panic!("analisar --");
        };
        assert_eq!(name, "--app");
    }

    #[test]
    fn options_belong_to_their_command() {
        let Launch::Run(Command::Programs, options) = launch(&[
            "programas",
            "--busca",
            "steam",
            "--limite=5",
            "--ordem",
            "nome",
            "--max-idade",
            "15",
            "--atualizar",
            "--json",
        ]) else {
            panic!("programas");
        };
        assert_eq!(options.search.as_deref(), Some("steam"));
        assert_eq!(
            (options.limit, options.order, options.max_age, options.refresh, options.json),
            (Some(5), Order::Name, Some(900), true, true)
        );

        let Launch::Run(Command::Disk(folders), options) = launch(&[
            "disco",
            r"C:\Users",
            "--profundidade",
            "2",
            "--max-idade",
            "3",
            "--arquivos",
            "--busca",
            "dump",
            "--ext",
            ".log,.TMP",
            "--min-mb",
            "10",
        ]) else {
            panic!("disco");
        };
        assert_eq!(folders, [PathBuf::from(r"C:\Users")]);
        assert_eq!(
            (options.depth, options.max_age, options.files, options.min_mb),
            (Some(2), Some(180), true, Some(10))
        );
        assert_eq!(options.search.as_deref(), Some("dump"));
        assert_eq!(options.exts, vec!["log", "tmp"]);

        // Large `--max-idade` saturates instead of overflowing.
        let Launch::Run(Command::Disk(_), options) =
            launch(&["disco", "--max-idade", &usize::MAX.to_string()])
        else {
            panic!("saturating max-idade");
        };
        assert_eq!(options.max_age, Some(u64::MAX));

        assert!(usage(&["sobras", "--arquivos"]), "--arquivos is only for disco");
        let Launch::Run(Command::Disk(folders), options) =
            launch(&["disco", r"C:\A", "--pastas", "build, Target", r"D:\B", "--mais-antigo-que", "90"])
        else {
            panic!("disco --pastas");
        };
        assert_eq!(folders, [PathBuf::from(r"C:\A"), PathBuf::from(r"D:\B")]);
        assert_eq!(options.folder_names, ["build", "Target"]);
        assert_eq!(options.older_than_days, Some(90));
        assert!(usage(&["sobras", "--mais-antigo-que", "90"]));
        for args in [
            &["disco", ".", "--pastas", "build", "target"][..],
            &["disco", ".", "--pastas", "build,", "target"][..],
            &["disco", ".", "--pastas", "build", ".venv"][..],
            &["disco", ".", "--ext", "log", "tmp"][..],
        ] {
            assert!(usage(args), "a list with spaces is not a folder: {args:?}");
        }
        assert!(!usage(&["disco", "--pastas", "build", r".\target"]));
        assert!(!usage(&["disco", "--ext", "log", "."]));
        assert!(!usage(&["disco", "--ext", "log", "C:"]));
        assert!(usage(&["disco", r"C:\", "--pastas", ","]), "no names");
        assert!(usage(&["disco", "--pastas", r"C:\A"]), "names, not paths");
        assert!(usage(&["disco", r"C:\", "--pastas", "build", "--busca", "x"]));
        assert!(usage(&["disco", r"C:\", "--ext", "log", "--pastas", "build"]));
        assert!(usage(&["disco", r"C:\", "--ext", ",,"]), "empty extensions");
        assert!(usage(&["programas", "--limite"]), "a value is missing");
        assert!(usage(&["programas", "--limite", "muitos"]));
        assert!(usage(&["programas", "--ordem", "data"]));
        assert!(!usage(&["remover", r"C:\A", "--limite", "5"]), "long plans show their largest");
        assert!(usage(&["remover", "--confirmar", "--json"]), "an option is not a plan");
        assert!(usage(&["analisar", "--chave", "--json"]));
        assert!(!usage(&["analisar", "--chave=--x"]), "a value with -- goes after =");
        assert!(!usage(&["remover", "--conteudo", r"C:\Temp"]));
        assert!(usage(&["remover", "--conteudo", "--confirmar", "abcd1234"]));
    }

    #[test]
    fn removal_takes_paths_or_a_plan_never_both() {
        let Launch::Run(Command::Remove(paths), options) =
            launch(&["remover", r"C:\A", r"D:\B c", "--incluir-saves", "--so-verificar"])
        else {
            panic!("remover");
        };
        assert_eq!(paths, [PathBuf::from(r"C:\A"), PathBuf::from(r"D:\B c")]);
        assert!(options.include_saves);
        assert!(options.dry_run);

        let Launch::Run(Command::Remove(paths), options) =
            launch(&["remover", "--stdin", "--so-verificar", "--json"])
        else {
            panic!("remover --stdin");
        };
        assert!(paths.is_empty());
        assert!(options.stdin);
        assert!(options.dry_run);
        assert!(options.json);

        assert_eq!(
            launch(&["remover", "--confirmar", "0a1b2c3d", "--json"]),
            Launch::Run(
                Command::Confirm("0a1b2c3d".into()),
                Options {
                    json: true,
                    ..Options::default()
                }
            )
        );
        // `"C:\Pasta\"` typed in a terminal arrives with the quote.
        let Launch::Run(Command::Remove(paths), _) = launch(&["remover", "C:\\Pasta\\\""]) else {
            panic!("remover with a stray quote");
        };
        assert_eq!(paths, [PathBuf::from(r"C:\Pasta\")]);
        assert!(usage(&["remover"]), "nothing to remove");
        assert!(usage(&["remover", r"C:\A", "--confirmar", "0a1b2c3d"]));
        assert!(usage(&["remover", "--confirmar", "0a1b2c3d", r"C:\A"]));
        assert!(usage(&["remover", "--stdin", "--confirmar", "0a1b2c3d"]));
        assert!(usage(&["remover", "--so-verificar", "--confirmar", "0a1b2c3d"]));
        assert!(usage(&["remover", "--confirmar"]));
        assert!(usage(&["sobras", "--incluir-saves"]));
    }

    #[test]
    fn the_command_is_installed_and_taken_back() {
        assert_eq!(
            launch(&["instalar-comando"]),
            Launch::Run(Command::AddToPath, Options::default())
        );
        assert_eq!(
            launch(&["instalar-comando", "--desfazer"]),
            Launch::Run(Command::RemoveFromPath, Options::default())
        );
        assert!(usage(&["instalar-comando", r"C:\A"]));
        assert!(usage(&["resumo", "--desfazer"]));
    }

    #[test]
    fn programs_are_named_with_or_without_quotes() {
        assert_eq!(
            launch(&["analisar", "Jogo", "Antigo"]),
            Launch::Run(Command::Analyze("Jogo Antigo".into()), Options::default())
        );
        let Launch::Run(Command::Analyze(name), options) =
            launch(&["analisar", "--chave", "Git_is1", "--max-idade", "5", "--atualizar"])
        else {
            panic!("analisar --chave");
        };
        assert!(name.is_empty());
        assert_eq!(options.key.as_deref(), Some("Git_is1"));
        assert_eq!(options.max_age, Some(300));
        assert!(options.refresh);

        let Launch::Run(Command::CheckUninstall(name), options) =
            launch(&["desinstalar", "Jogo Antigo", "--conferir", "--chave", "k1"])
        else {
            panic!("desinstalar --conferir");
        };
        assert_eq!(name, "Jogo Antigo");
        assert_eq!(options.key.as_deref(), Some("k1"));
        assert!(matches!(
            launch(&["desinstalar", "--chave", "k1", "--conferir"]),
            Launch::Run(Command::CheckUninstall(_), _)
        ));
        assert!(matches!(
            launch(&["desinstalar", "Jogo"]),
            Launch::Run(Command::Uninstall(_), _)
        ));
        assert!(usage(&["analisar"]), "a name or --chave is needed");
        assert!(usage(&["analisar", "Jogo", "--conferir"]), "--conferir is for desinstalar");
    }

    #[test]
    fn duplicates_registry_history_and_summary_take_their_own_options() {
        let Launch::Run(Command::Duplicates(folders), options) =
            launch(&["duplicados", r"C:\Fotos", r"D:\Fotos", "--min-mb", "50", "--tecnicos"])
        else {
            panic!("duplicados");
        };
        assert_eq!(folders.len(), 2);
        assert_eq!((options.min_mb, options.technical), (Some(50), true));
        let Launch::Run(Command::Registry, options) = launch(&["registro", "--busca", "steam"]) else {
            panic!("registro");
        };
        assert_eq!(options.search.as_deref(), Some("steam"));
        assert!(usage(&["registro", r"C:\"]));
        assert!(usage(&["disco", "--tecnicos"]));

        let Launch::Run(Command::History, options) = launch(&["historico", "--limite", "5", "--json"])
        else {
            panic!("historico");
        };
        assert_eq!((options.limit, options.json), (Some(5), true));

        let Launch::Run(Command::Summary, options) =
            launch(&["resumo", "--max-idade", "20", "--json"])
        else {
            panic!("resumo");
        };
        assert_eq!((options.max_age, options.json), (Some(1200), true));
        assert!(usage(&["resumo", "--limite", "5"]));
        assert!(HELP.len() < 3_300, "HELP should stay concise ({} bytes)", HELP.len());
    }

    #[test]
    fn wave2_commands_and_flags_parse_and_reject_invalid_combinations() {
        // disco --profundidade rejects 0 and > 10 instead of silently clamping.
        assert!(usage(&["disco", r"C:\", "--profundidade", "0"]));
        assert!(usage(&["disco", r"C:\", "--profundidade", "11"]));
        let Launch::Run(Command::Disk(_), opts) = launch(&["disco", r"C:\", "--profundidade", "10"])
        else {
            panic!("disco depth 10");
        };
        assert_eq!(opts.depth, Some(10));

        // duplicados default limit is 10 vs explicit --limite; --preparar-remocao gates removal flags.
        let Launch::Run(Command::Duplicates(_), opts) = launch(&["duplicados"]) else {
            panic!("duplicados default");
        };
        assert_eq!(opts.limit, None);
        assert_eq!(opts.limit_or(10), 10);
        assert_eq!(opts.limit_or(20), 20);

        let Launch::Run(Command::Duplicates(_), opts) = launch(&[
            "duplicados",
            "--limite",
            "3",
            "--preparar-remocao",
            "--so-verificar",
            "--incluir-saves",
        ]) else {
            panic!("duplicados prepare");
        };
        assert_eq!(opts.limit_or(10), 3);
        assert_eq!((opts.prepare_remove, opts.dry_run, opts.include_saves), (true, true, true));
        // Order-independent: --so-verificar before --preparar-remocao works.
        assert!(matches!(
            launch(&["duplicados", "--so-verificar", "--preparar-remocao"]),
            Launch::Run(Command::Duplicates(_), _)
        ));
        assert!(usage(&["duplicados", "--so-verificar"]));
        assert!(usage(&["duplicados", "--incluir-saves"]));

        // caches command
        let Launch::Run(Command::Caches, opts) =
            launch(&["caches", "--max-idade", "15", "--limite", "8", "--json"])
        else {
            panic!("caches");
        };
        assert_eq!((opts.max_age, opts.limit, opts.json), (Some(900), Some(8), true));
        assert!(usage(&["caches", r"C:\"]));
        assert!(usage(&["caches", "--atualizar"]));

        // sobras now accepts --max-idade and --atualizar.
        let Launch::Run(Command::Leftovers, opts) =
            launch(&["sobras", "--max-idade", "5", "--atualizar"])
        else {
            panic!("sobras");
        };
        assert_eq!((opts.max_age, opts.refresh), (Some(300), true));

        // registro --origem, --limpar-hkcu, --so-verificar, --confirmar-registro
        let Launch::Run(Command::Registry, opts) = launch(&["registro", "--origem", "Steam"]) else {
            panic!("registro --origem");
        };
        assert_eq!(opts.origin.as_deref(), Some("Steam"));

        let Launch::Run(Command::CleanRegistryHkcu, opts) =
            launch(&["registro", "--so-verificar", "--limpar-hkcu", "--origem", "Steam"])
        else {
            panic!("registro --limpar-hkcu");
        };
        assert!(opts.dry_run);
        assert_eq!(opts.origin.as_deref(), Some("Steam"));

        let Launch::Run(Command::ConfirmRegistry(id), opts) =
            launch(&["registro", "--confirmar-registro", "0a1b2c3d", "--json"])
        else {
            panic!("registro --confirmar-registro");
        };
        assert_eq!(id, "0a1b2c3d");
        assert!(opts.json);

        assert!(usage(&["registro", "--so-verificar"]));
        assert!(usage(&["registro", "--busca", "steam", "--limpar-hkcu"]));
        assert!(usage(&["registro", "--limpar-hkcu", "--busca", "steam"]));
        assert!(usage(&["registro", "--busca", "steam", "--origem", "steam"]));
        assert!(usage(&["registro", "--origem", "  "]));
        assert!(usage(&["registro", "--confirmar-registro", "0a1b2c3d", "--limpar-hkcu"]));
        assert!(usage(&["registro", "--confirmar-registro", "0a1b2c3d", "--origem", "a"]));
        assert!(usage(&["registro", "--confirmar-registro", "0a1b2c3d", "--busca", "abc"]));
        assert!(usage(&["registro", "--confirmar-registro", "0a1b2c3d", "--so-verificar"]));
        assert!(usage(&["registro", "--confirmar-registro", "0a1b2c3d", "--limite", "5"]));

        // desinstalar --aguardar --timeout
        let Launch::Run(Command::Uninstall(name), opts) =
            launch(&["desinstalar", "Meu App", "--aguardar", "--timeout", "120"])
        else {
            panic!("desinstalar --aguardar");
        };
        assert_eq!(name, "Meu App");
        assert_eq!((opts.wait, opts.timeout_secs), (true, Some(120)));
        assert!(usage(&["desinstalar", "Meu App", "--aguardar", "--timeout", "0"]));
        assert!(usage(&["desinstalar", "Meu App", "--aguardar", "--timeout", "3601"]));
        assert!(usage(&["desinstalar", "Meu App", "--timeout", "60"]));
        assert!(usage(&["desinstalar", "Meu App", "--aguardar", "--conferir"]));
        assert!(usage(&["desinstalar", "Meu App", "--conferir", "--timeout", "60"]));

        // remover --depois ALVO
        let Launch::Run(Command::Remove(paths), opts) =
            launch(&["remover", "--depois", "Jogo Antigo", r"C:\Users\Ana\AppData\Local\Jogo"])
        else {
            panic!("remover --depois");
        };
        assert_eq!(opts.after_audit.as_deref(), Some("Jogo Antigo"));
        assert_eq!(paths, [PathBuf::from(r"C:\Users\Ana\AppData\Local\Jogo")]);
        assert!(usage(&["remover", "--depois", "   ", r"C:\A"]));
        assert!(usage(&["remover", "--depois", "Jogo", "--confirmar", "0a1b2c3d"]));
        assert!(usage(&["remover", "--confirmar", "0a1b2c3d", "--depois", "Jogo"]));
    }
}
