mod support;

use std::fs;

use perehod_common::ARGV_MAX_LEN;
use perehod_core::dpi::{
    compile, format_argv_for_display, validate, validate_with_stem, CompiledCommand,
};
use support::{
    engine_root, golden_dir, load_seed_profile, seeds_ctx, ENGINE_ROOT_STR, SEED_PROFILE_IDS,
};

fn render_golden(command: &CompiledCommand) -> String {
    let mut out = format!(
        "program={}\ncwd={}\n",
        command.program.display(),
        command.cwd.display()
    );
    for arg in &command.args {
        out.push_str(arg);
        out.push('\n');
    }
    out
}

fn compile_seed(id: &str) -> CompiledCommand {
    let profile = load_seed_profile(id);
    compile(&profile, &engine_root(), None).unwrap_or_else(|err| panic!("{id}: {err}"))
}

fn split_profiles(args: &[String]) -> Vec<Vec<String>> {
    let start = args
        .iter()
        .position(|arg| arg.starts_with("--name="))
        .expect("нет --name в argv");
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for arg in &args[start..] {
        if arg == "--new" {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(arg.clone());
        }
    }
    assert!(current.is_empty(), "аргументы после последнего --new");
    segments
}

#[test]
fn golden_argv_matches_all_seed_profiles() {
    for id in SEED_PROFILE_IDS {
        let command = compile_seed(id);
        assert_eq!(command.argv_for_log, command.args, "{id}");
        assert_eq!(
            command.program,
            engine_root().join("bin").join("winws2.exe")
        );
        assert_eq!(command.cwd, engine_root().join("bin"));

        let golden_path = golden_dir().join(format!("{id}.txt"));
        let golden = fs::read_to_string(&golden_path)
            .unwrap_or_else(|err| panic!("read {golden_path:?}: {err}"))
            .replace("\r\n", "\n");
        let rendered = render_golden(&command);
        assert_eq!(rendered, golden, "golden argv расходится для {id}");
    }
}

#[test]
fn seed_profiles_validate_with_fixture_context() {
    let ctx = seeds_ctx();
    for id in SEED_PROFILE_IDS {
        let profile = load_seed_profile(id);
        validate(&profile, &ctx).unwrap_or_else(|err| panic!("{id}: {err}"));
        validate_with_stem(&profile, id, &ctx).unwrap_or_else(|err| panic!("{id}: {err}"));
        let by_ctx = compile(&profile, &engine_root(), Some(&ctx))
            .unwrap_or_else(|err| panic!("{id}: {err}"));
        let by_none =
            compile(&profile, &engine_root(), None).unwrap_or_else(|err| panic!("{id}: {err}"));
        assert_eq!(by_ctx, by_none, "{id}");

        let wrong = validate_with_stem(&profile, "other-stem", &ctx).unwrap_err();
        assert!(
            matches!(
                wrong,
                perehod_core::dpi::ProfileError::ProfileIdMismatch { .. }
            ),
            "{id}: {wrong}"
        );
    }
}

#[test]
fn golden_invariants() {
    let root = engine_root();
    let root_str = ENGINE_ROOT_STR;
    let expected_lua = [
        format!("--lua-init=@{root_str}\\lua\\blobs.lua"),
        format!("--lua-init=@{root_str}\\lua\\zapret-lib.lua"),
        format!("--lua-init=@{root_str}\\lua\\zapret-antidpi.lua"),
    ];
    let protected_exclude = format!("--hostlist-exclude={root_str}\\lists\\protected-exclude.txt");
    let list_exclude = format!("--hostlist-exclude={root_str}\\lists\\list-exclude.txt");
    let zero_blob = "--blob=zero4:0x00000000";

    for id in SEED_PROFILE_IDS {
        let command = compile_seed(id);
        let args = &command.args;

        assert_eq!(
            args[0], "--wf-tcp-out=80,443,2053,2083,2087,2096,8443",
            "{id}"
        );
        assert_eq!(args[1], "--wf-udp-out=443,19294-19344,50000-50100", "{id}");

        // Три lua-init строго в нужном порядке.
        let lua_positions: Vec<usize> = expected_lua
            .iter()
            .map(|expected| {
                let pos = args
                    .iter()
                    .position(|arg| arg == expected)
                    .unwrap_or_else(|| panic!("{id}: нет {expected}"));
                assert_eq!(
                    args.iter().filter(|arg| *arg == expected).count(),
                    1,
                    "{id}: дубль {expected}"
                );
                pos
            })
            .collect();
        assert!(
            lua_positions.windows(2).all(|w| w[0] + 1 == w[1]),
            "{id}: lua-init не подряд/не в порядке: {lua_positions:?}"
        );

        // zero4: глобальный blob только у двух профилей и до --lua-init.
        let zero_count = args.iter().filter(|arg| *arg == zero_blob).count();
        let expect_zero = id == "general-fake-tls-auto"
            || id == "general-fake-tls-auto-alt"
            || id == "general-mixed";
        if expect_zero {
            assert_eq!(zero_count, 1, "{id}");
            let zero_pos = args.iter().position(|arg| arg == zero_blob).unwrap();
            assert!(zero_pos < lua_positions[0], "{id}: zero4 после lua-init");
        } else {
            assert_eq!(zero_count, 0, "{id}: лишний zero4");
        }

        // Запрещённые аргументы/фрагменты.
        for arg in args {
            for forbidden in [
                "--ipset",
                "--template",
                "--import",
                "1024-65535",
                "wssize",
                "quic-upgrade",
                "--payload=all",
            ] {
                assert!(
                    !arg.contains(forbidden),
                    "{id}: запрещённый фрагмент {forbidden} в {arg}"
                );
            }
            assert!(
                !arg.chars().any(|c| c.is_whitespace() || c.is_control()),
                "{id}: пробел/управляющий символ в {arg}"
            );
            assert!(
                !arg.contains('"'),
                "{id}: кавычка/инъекция в аргументе {arg}"
            );
        }

        // --new после каждого профиля: 5 профилей -> 5 --new.
        assert_eq!(args.last().map(String::as_str), Some("--new"), "{id}");
        assert_eq!(
            args.iter().filter(|arg| arg.as_str() == "--new").count(),
            5,
            "{id}"
        );
        let segments = split_profiles(args);
        assert_eq!(segments.len(), 5, "{id}");

        let mut names: Vec<&str> = Vec::new();
        for (index, segment) in segments.iter().enumerate() {
            let expected_name = format!("--name={id}-{}", index + 1);
            assert_eq!(segment[0], expected_name, "{id}");
            names.push(&segment[0]);
            assert!(
                segment[0].chars().all(|c| c.is_ascii_graphic() && c != '"'),
                "{id}: имя не ASCII/содержит кавычки: {}",
                segment[0]
            );

            let has_hostlist = segment[0].starts_with("--name=")
                && segment.iter().any(|arg| {
                    arg.starts_with("--hostlist=") || arg.starts_with("--hostlist-domains=")
                });
            if index == 1 {
                // Discord Voice: без hostlist/hostlist-exclude.
                assert_eq!(segment[1], "--filter-udp=19294-19344,50000-50100", "{id}");
                assert_eq!(segment[2], "--filter-l7=discord,stun", "{id}");
                assert!(
                    !segment.iter().any(|arg| arg.starts_with("--hostlist")),
                    "{id}: у Discord Voice не должно быть hostlist*"
                );
                assert_eq!(
                    segment
                        .iter()
                        .filter(|arg| arg.starts_with("--payload="))
                        .count(),
                    1,
                    "{id}: payload у Voice"
                );
            } else {
                assert!(has_hostlist, "{id}: фильтр {} без hostlist", index + 1);
                let protected_count = segment
                    .iter()
                    .filter(|arg| **arg == protected_exclude)
                    .count();
                assert_eq!(
                    protected_count,
                    1,
                    "{id}: protected-exclude у фильтра {}",
                    index + 1
                );
                let list_exclude_pos = segment
                    .iter()
                    .position(|arg| *arg == list_exclude)
                    .unwrap_or_else(|| panic!("{id}: нет list-exclude"));
                let protected_pos = segment
                    .iter()
                    .position(|arg| *arg == protected_exclude)
                    .unwrap();
                assert!(
                    protected_pos > list_exclude_pos,
                    "{id}: protected-exclude должен идти после list-exclude"
                );
            }
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 5, "{id}: имена профилей не уникальны");

        // Step-level payload=http_req и его подавление при повторе.
        let http_req_count = args
            .iter()
            .filter(|arg| arg.as_str() == "--payload=http_req")
            .count();
        let multi_phase = matches!(
            id,
            "general-alt"
                | "general-alt3"
                | "general-fake-tls-auto"
                | "general-fake-tls-auto-alt"
                | "general-mixed"
                | "general-simple-fake"
                | "general-simple-fake-alt"
        );
        if multi_phase {
            assert_eq!(http_req_count, 1, "{id}: step-level payload=http_req");
            let last_segment = segments.last().unwrap();
            assert!(
                last_segment
                    .iter()
                    .any(|arg| arg == "--payload=tls_client_hello"),
                "{id}: фильтровый payload последней фазы"
            );
        } else {
            assert_eq!(http_req_count, 0, "{id}: лишний step-level http_req");
        }

        // tls_mod с внутренним '=' и запятыми — один аргумент.
        let has_tls_mod = matches!(
            id,
            "general-alt"
                | "general-alt3"
                | "general-fake-tls-auto"
                | "general-fake-tls-auto-alt"
                | "general-mixed"
        );
        if has_tls_mod {
            assert!(
                args.iter()
                    .any(|arg| arg.contains("tls_mod=rnd,dupsid,sni=www.google.com")),
                "{id}: нет tls_mod sni=www.google.com"
            );
        }
        if id == "general-alt3" {
            assert!(
                args.iter()
                    .any(|arg| arg.contains("tls_mod=rnd,dupsid,sni=ya.ru")),
                "{id}: нет tls_mod sni=ya.ru"
            );
        }

        // Длина argv ≤ 30000 (с путём к программе и пробелами).
        let total_len = root
            .join("bin")
            .join("winws2.exe")
            .display()
            .to_string()
            .len()
            + args
                .iter()
                .map(|arg| arg.chars().count() + 1)
                .sum::<usize>();
        assert!(total_len <= ARGV_MAX_LEN, "{id}: argv {total_len}");

        // Отображение команды содержит программу и аргументы без лишних кавычек.
        let display = format_argv_for_display(&command);
        assert!(display.starts_with(&format!("{} ", command.program.display())));
        assert!(display.contains("--wf-tcp-out=80,443,2053,2083,2087,2096,8443"));
        assert_eq!(display, command.format_for_display());
        assert!(!display.contains('\n'));
    }
}
