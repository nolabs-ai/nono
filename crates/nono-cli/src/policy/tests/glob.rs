use super::*;

#[test]
fn test_expand_glob_path_stops_at_pattern_depth() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::create_dir_all(root.join("repo/.git")).expect("mkdir");
    std::fs::create_dir_all(root.join("repo/node_modules/deep")).expect("mkdir");

    let deep = root.join("repo/node_modules/deep/file.json");
    std::fs::write(&deep, "").expect("write");

    let pattern = format!("{}/*/.git", root.display());
    GLOB_DIRS_READ.set(0);
    let result = expand_glob_path(&pattern).expect("ok");
    assert_eq!(result, vec![root.join("repo/.git")]);
    assert_eq!(GLOB_DIRS_READ.get(), 2);

    let pattern = format!("{}/*.json", root.display());
    GLOB_DIRS_READ.set(0);
    assert!(expand_glob_deny_paths(&pattern).expect("ok").is_empty());
    assert_eq!(GLOB_DIRS_READ.get(), 1);

    let pattern = format!("{}/**/*.json", root.display());
    assert_eq!(expand_glob_path(&pattern).expect("ok"), vec![deep]);
}

#[test]
#[cfg(unix)]
fn test_expand_glob_deny_paths_keeps_escaping_symlink_at_pattern_depth() {
    let outside = tempfile::tempdir().expect("tempdir");
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::create_dir(root.join("repo")).expect("mkdir");
    let link = root.join("repo/.git");
    std::os::unix::fs::symlink(outside.path(), &link).expect("symlink");

    let pattern = format!("{}/*/.git", root.display());
    assert!(expand_glob_path(&pattern).expect("ok").is_empty());
    assert_eq!(expand_glob_deny_paths(&pattern).expect("ok"), vec![link]);
}
