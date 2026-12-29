//! The rules for local path TEXT, asked as questions, so that a platform with drive letters, two separators and names that
//! ignore case could answer the same questions by its own rules. Linux's answers are CPython's `posixpath` where a function
//! says so. Nothing here touches the file system or reads the working directory, and nothing here is policy: which path is
//! refused, in which words and in which order stays with the crate that owns the door.
//!
//! A URL, a page route, a glob, an archive entry name, the `PATH` variable and a MIME type are not local path text, and do not
//! come here.
//!
//! **Several functions look alike and are not.** There are four ways to put a name after a directory, and two ways to keep
//! the parts of a path, because they answer differently on an empty string, a trailing slash or a second path that is
//! absolute. Each says which.

use std::borrow::Borrow;

/// Does `path` start from the root, whatever directory the process is in?
#[must_use]
pub fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
}

/// [`is_absolute`] for a path that may not be UTF-8.
#[must_use]
pub fn is_absolute_bytes(path: &[u8]) -> bool {
    path.starts_with(b"/")
}

/// Is `path` the text of the file system's root? Text only: `//`, `/.` and `/a/..` are not it. A caller that must never act on
/// the root asks this of the REAL path: [`normalize`] settles `/.` and `/a/..` but keeps `//`.
#[must_use]
pub fn is_root(path: &str) -> bool {
    path == "/"
}

/// Does `path` end in a separator, which makes it name a directory?
#[must_use]
pub fn ends_with_separator(path: &str) -> bool {
    path.ends_with('/')
}

/// `path` without any trailing separator. The root becomes the EMPTY string.
#[must_use]
pub fn trim_trailing_separators(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// `posixpath.join(base, path)`: an absolute `path` replaces `base`; an empty `base` is `path` alone; otherwise one separator
/// stands between them unless `base` already ends in one. An empty `path` leaves `base` ending in a separator.
#[must_use]
pub fn join(base: &str, path: &str) -> String {
    if is_absolute(path) { path.to_string() } else { join_relative(base, path) }
}

/// `rest` below `dir`, where `rest` NEVER replaces `dir`, even when it is absolute (then the text holds both). An empty `dir`
/// is `rest` alone; a `dir` that ends in a separator gets no second one. For a `rest` known to be a plain name or relative: a
/// `..` in it is kept, so the result can lie outside `dir`.
#[must_use]
pub fn join_relative(dir: &str, rest: &str) -> String {
    if dir.is_empty() || ends_with_separator(dir) { format!("{dir}{rest}") } else { format!("{dir}/{rest}") }
}

/// The path of `name` inside the directory `dir`: one separator, none added to a `dir` that ends in one. Unlike
/// [`join_relative`], an EMPTY `dir` still gets the separator, so `name` is then read from the root. `name` is not checked: one
/// that holds a separator or is `..` leads elsewhere.
#[must_use]
pub fn child_of(dir: &str, name: &str) -> String {
    if ends_with_separator(dir) { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

/// `dir`, one separator, `name`, whatever either holds: a `dir` that ends in a separator gets a second one, and an empty `dir`
/// makes `name` absolute. For a directory already known to have no trailing separator, and for text that is printed as built.
#[must_use]
pub fn separated(dir: &str, name: &str) -> String {
    format!("{dir}/{name}")
}

/// `posixpath.normpath`: collapse `//`, `.` and `a/..` textually. A path that normalises to nothing is `"."`; exactly two
/// leading slashes are kept (POSIX), one or three or more are one.
#[must_use]
pub fn normalize(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let initial = if path.starts_with("//") && !path.starts_with("///") {
        2
    } else if is_absolute(path) {
        1
    } else {
        0
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in components(path) {
        if comp != ".." || (initial == 0 && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = relative(&comps);
    let out = format!("{}{}", "/".repeat(initial), joined);
    if out.is_empty() { ".".to_string() } else { out }
}

/// `posixpath.basename`: what follows the last separator, empty when `path` ends in one.
#[must_use]
pub fn file_name(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
}

/// `posixpath.dirname`: what comes before the last separator, without the separators that end it unless it is nothing else.
/// Empty for a plain name.
#[must_use]
pub fn parent(path: &str) -> String {
    let head = &path[..path.len() - file_name(path).len()];
    if !head.is_empty() && head.bytes().any(|b| b != b'/') {
        trim_trailing_separators(head).to_string()
    } else {
        head.to_string()
    }
}

/// `path` without the extension of its last component: from the last dot of that component on, unless that dot is its first
/// character. A path with no extension is returned whole.
#[must_use]
pub fn strip_extension(path: &str) -> &str {
    let name = file_name(path);
    match name.rfind('.') {
        Some(0) | None => path,
        Some(i) => &path[..path.len() - name.len() + i],
    }
}

/// The root an absolute `path` starts from, and the rest of it after that one separator (which may start with another).
/// `None` for a relative path.
#[must_use]
pub fn split_root(path: &str) -> Option<(&str, &str)> {
    is_absolute(path).then(|| path.split_at(1))
}

/// The text before the first separator and the text after it: the whole path and nothing when there is none.
#[must_use]
pub fn split_first(path: &str) -> (&str, &str) {
    path.split_once('/').unwrap_or((path, ""))
}

/// Every non-empty part between separators, `.` and `..` included. The root is not one of them.
pub fn names(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|p| !p.is_empty())
}

/// [`names`] without the `.` parts, which name nothing.
pub fn components(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    names(path).filter(|p| *p != ".")
}

/// The relative path made of `parts`, in order. No parts is the empty string.
#[must_use]
pub fn relative<S: Borrow<str>>(parts: &[S]) -> String {
    parts.join("/")
}

/// The absolute path made of `parts` below the root. No parts is the root.
#[must_use]
pub fn rooted<S: Borrow<str>>(parts: &[S]) -> String {
    format!("/{}", relative(parts))
}

/// `path` with its empty and `.` parts dropped and NOTHING else changed: `..` stays, because only the file system can say what
/// it leads to. One leading separator for an absolute path (two are not kept, unlike [`normalize`]); `"."` when nothing is left.
#[must_use]
pub fn without_dot_components(path: &str) -> String {
    let parts: Vec<&str> = components(path).collect();
    if is_absolute(path) {
        rooted(&parts)
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        relative(&parts)
    }
}

/// Does a NORMALISED relative path climb out of the directory it starts in? `false` says nothing about an absolute path, or about
/// one that was not normalised (`a/../..` answers `false`).
#[must_use]
pub fn leads_above(normalized: &str) -> bool {
    normalized == ".." || normalized.starts_with("../")
}

/// Is `candidate` the directory `root` or inside it, by whole components and never by a prefix of the text:
/// `os.path.commonpath([root, candidate]) == root`. `false` when one is absolute and the other is not. `..` is a name like any
/// other here, so a decision about a file asks this of two REAL paths; `root` is compared as text, so a `root` with a trailing,
/// doubled or `.` part contains nothing, and an EMPTY `root` contains every relative path, `../x` included.
#[must_use]
pub fn is_within(candidate: &str, root: &str) -> bool {
    if is_absolute(candidate) != is_absolute(root) {
        return false;
    }
    let (a, b): (Vec<&str>, Vec<&str>) = (components(root).collect(), components(candidate).collect());
    let common = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let prefix = if is_absolute(root) { "/" } else { "" };
    format!("{prefix}{}", relative(&a[..common])) == root
}

/// The longest leading run of [`names`] two ABSOLUTE paths share, as an absolute path (the root when they share none).
#[must_use]
pub fn common_ancestor(a: &str, b: &str) -> String {
    let common: Vec<&str> = names(a).zip(names(b)).take_while(|(x, y)| x == y).map(|(x, _)| x).collect();
    rooted(&common)
}

/// What is left of `path` below the directory `root`, which the caller has already found it to be within: empty when the two
/// are the same directory. It strips text and decides nothing: ask [`is_within`] first, because `/r-evil/x` below `/r` comes back as
/// `-evil/x`, and a `path` that does not start with `root` comes back whole, without its leading separators.
#[must_use]
pub fn rest_below<'a>(path: &'a str, root: &str) -> &'a str {
    path.strip_prefix(trim_trailing_separators(root)).unwrap_or(path).trim_start_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inputs that tell near-identical path rules apart. Every one-argument table below answers for each of them, in order.
    const AWKWARD: [&str; 21] =
        ["", ".", "..", "/", "//", "///", "//a", "a", "a/", "a//b", "/a/../..", "../a", "/a/./b/", "a/..", "/..", "~", "~/x", "a\\b", "C:\\x", "é/ü", "/é/.x.y"];

    fn long() -> String {
        "/abcdefghij".repeat(500)
    }

    fn each<T: PartialEq + std::fmt::Debug>(f: impl Fn(&'static str) -> T, want: [T; 21]) {
        for (input, want) in AWKWARD.into_iter().zip(want) {
            assert_eq!(f(input), want, "{input:?}");
        }
    }

    fn at(yes: &[usize]) -> [bool; 21] {
        std::array::from_fn(|i| yes.contains(&i))
    }

    #[test]
    fn what_is_absolute_the_root_or_a_directory_by_its_text() {
        let absolute = [3, 4, 5, 6, 10, 12, 14, 20];
        each(is_absolute, at(&absolute));
        each(|p| is_absolute_bytes(p.as_bytes()), at(&absolute));
        assert!(is_absolute_bytes(b"/\xff") && !is_absolute_bytes(b"\xff/"));
        each(is_root, at(&[3]));
        each(ends_with_separator, at(&[3, 4, 5, 8, 12]));
        each(
            trim_trailing_separators,
            ["", ".", "..", "", "", "", "//a", "a", "a", "a//b", "/a/../..", "../a", "/a/./b", "a/..", "/..", "~", "~/x", "a\\b", "C:\\x", "é/ü", "/é/.x.y"],
        );
        assert!(is_absolute(&long()) && !is_root(&long()));
    }

    #[test]
    fn the_four_joins_differ_on_an_empty_directory_a_trailing_slash_and_an_absolute_name() {
        for (dir, name, joined, relative_, child, plain) in [
            ("/a", "b", "/a/b", "/a/b", "/a/b", "/a/b"),
            ("/a/", "b", "/a/b", "/a/b", "/a/b", "/a//b"),
            ("/a//", "b", "/a//b", "/a//b", "/a//b", "/a///b"),
            ("", "b", "b", "b", "/b", "/b"),
            ("/", "b", "/b", "/b", "/b", "//b"),
            ("a", "/b", "/b", "a//b", "a//b", "a//b"),
            ("a/", "/b", "/b", "a//b", "a//b", "a///b"),
            ("", "/b", "/b", "/b", "//b", "//b"),
            ("/a", "", "/a/", "/a/", "/a/", "/a/"),
            ("", "", "", "", "/", "/"),
            ("..", "..", "../..", "../..", "../..", "../.."),
            ("é", "ü", "é/ü", "é/ü", "é/ü", "é/ü"),
            ("a\\", "C:\\x", "a\\/C:\\x", "a\\/C:\\x", "a\\/C:\\x", "a\\/C:\\x"),
            ("~", "x", "~/x", "~/x", "~/x", "~/x"),
        ] {
            assert_eq!(join(dir, name), joined, "join {dir:?} {name:?}");
            assert_eq!(join_relative(dir, name), relative_, "join_relative {dir:?} {name:?}");
            assert_eq!(child_of(dir, name), child, "child_of {dir:?} {name:?}");
            assert_eq!(separated(dir, name), plain, "separated {dir:?} {name:?}");
        }
        assert_eq!(join(&long(), "x"), format!("{}/x", long()));
    }

    #[test]
    fn normalize_is_posixpath_normpath() {
        each(
            normalize,
            [".", ".", "..", "/", "//", "/", "//a", "a", "a", "a/b", "/", "../a", "/a/b", ".", "/", "~", "~/x", "a\\b", "C:\\x", "é/ü", "/é/.x.y"].map(String::from),
        );
        for (raw, want) in [("/tmp/a/../b", "/tmp/b"), ("/tmp//a/./b/", "/tmp/a/b"), ("//tmp", "//tmp"), ("///tmp", "/tmp"), ("a/../..", ".."), ("/tmp/hop/../iris-session-V", "/tmp/iris-session-V")] {
            assert_eq!(normalize(raw), want, "{raw:?}");
        }
        assert_eq!(normalize(&long()), long());
    }

    #[test]
    fn the_last_component_and_the_parent_are_posixpaths() {
        assert_eq!(parent("/tmp/x"), "/tmp");
        assert_eq!(parent("/x"), "/");
        assert_eq!(parent("x"), "");
        assert_eq!(parent("//"), "//");
        assert_eq!(file_name("/tmp/x"), "x");
        assert_eq!(file_name("/tmp/"), "");
        each(file_name, ["", ".", "..", "", "", "", "a", "a", "", "b", "..", "a", "", "..", "..", "~", "x", "a\\b", "C:\\x", "ü", ".x.y"]);
        each(
            parent,
            ["", "", "", "/", "//", "///", "//", "", "a", "a", "/a/..", "..", "/a/./b", "a", "/", "", "~", "", "", "é", "/é"].map(String::from),
        );
        each(
            strip_extension,
            ["", ".", ".", "/", "//", "///", "//a", "a", "a/", "a//b", "/a/../.", "../a", "/a/./b/", "a/.", "/.", "~", "~/x", "a\\b", "C:\\x", "é/ü", "/é/.x"],
        );
        assert_eq!((strip_extension("/d.x/film.mp4"), strip_extension("/d.x/film"), strip_extension("..a")), ("/d.x/film", "/d.x/film", "."));
        assert_eq!(file_name(&long()), "abcdefghij");
    }

    #[test]
    fn the_parts_of_a_path_and_the_paths_made_of_parts() {
        let list = |p: &'static str| names(p).collect::<Vec<_>>().join(",");
        each(list, ["", ".", "..", "", "", "", "a", "a", "a", "a,b", "a,..,..", "..,a", "a,.,b", "a,..", "..", "~", "~,x", "a\\b", "C:\\x", "é,ü", "é,.x.y"].map(String::from));
        let kept = |p: &'static str| components(p).collect::<Vec<_>>().join(",");
        each(kept, ["", "", "..", "", "", "", "a", "a", "a", "a,b", "a,..,..", "..,a", "a,b", "a,..", "..", "~", "~,x", "a\\b", "C:\\x", "é,ü", "é,.x.y"].map(String::from));
        assert_eq!(names("/a/b").next_back(), Some("b"));
        each(
            without_dot_components,
            [".", ".", "..", "/", "/", "/", "/a", "a", "a", "a/b", "/a/../..", "../a", "/a/b", "a/..", "/..", "~", "~/x", "a\\b", "C:\\x", "é/ü", "/é/.x.y"].map(String::from),
        );
        assert_eq!((rooted::<&str>(&[]), relative::<&str>(&[])), ("/".to_string(), String::new()));
        assert_eq!((rooted(&["a", "b"]), relative(&["a".to_string(), "..".to_string()])), ("/a/b".to_string(), "a/..".to_string()));
        each(|p| split_root(p).map(|(root, rest)| format!("{root}|{rest}")), {
            let mut want: [Option<String>; 21] = std::array::from_fn(|_| None);
            for (i, text) in [(3, "/|"), (4, "/|/"), (5, "/|//"), (6, "/|/a"), (10, "/|a/../.."), (12, "/|a/./b/"), (14, "/|.."), (20, "/|é/.x.y")] {
                want[i] = Some(text.to_string());
            }
            want
        });
        each(
            |p| {
                let (head, tail) = split_first(p);
                format!("{head}|{tail}")
            },
            ["|", ".|", "..|", "|", "|/", "|//", "|/a", "a|", "a|", "a|/b", "|a/../..", "..|a", "|a/./b/", "a|..", "|..", "~|", "~|x", "a\\b|", "C:\\x|", "é|ü", "|é/.x.y"]
                .map(String::from),
        );
    }

    #[test]
    fn climbing_out_is_asked_of_a_normalised_relative_path() {
        each(leads_above, at(&[2, 11]));
        assert!(!leads_above("..a") && !leads_above("a/..") && leads_above("../.."));
    }

    #[test]
    fn inside_is_a_prefix_of_components_and_never_of_text() {
        assert!(is_within("/a/b/c", "/a/b"));
        assert!(is_within("/a/b", "/a/b"));
        assert!(!is_within("/a/bc", "/a/b"), "root-evil is not inside root");
        assert!(is_within("/anything", "/"));
        assert!(!is_within("/a", "/a/b"));
        assert!(!is_within("a/b", "/a"), "an absolute and a relative path are never inside one another");
        assert!(!is_within("/A/b", "/a"), "case is not folded");
        assert!(is_within("/a/./b//c/", "/a/b"));
        // the root is compared as text
        assert!(!is_within("/a/b", "/a/") && !is_within("//a/b", "//a") && !is_within("/a/b", "/./a"));
        assert!(is_within("//a/b", "/a"));
        each(|p| is_within(p, "/"), at(&[3, 4, 5, 6, 10, 12, 14, 20]));
        each(|p| is_within(p, "a"), at(&[7, 8, 9, 13]));
        each(|p| is_within(p, ""), at(&[0, 1, 2, 7, 8, 9, 11, 13, 15, 16, 17, 18, 19]));
        assert!(is_within(&long(), "/abcdefghij"));
    }

    #[test]
    fn what_two_paths_share_and_what_is_left_below_a_root() {
        assert_eq!(common_ancestor("/a/b/c", "/a/b/d"), "/a/b");
        assert_eq!(common_ancestor("/a/bc", "/a/b"), "/a");
        assert_eq!(common_ancestor("/a", "/b"), "/");
        assert_eq!(common_ancestor("//a/./b", "/a/./c"), "/a/.", "a `.` is a name here");
        each(
            |p| common_ancestor(p, "/a/b"),
            ["/", "/", "/", "/", "/", "/", "/a", "/a", "/a", "/a/b", "/a", "/", "/a", "/a", "/", "/", "/", "/", "/", "/", "/"].map(String::from),
        );
        assert_eq!(rest_below("/r/a/b", "/r"), "a/b");
        assert_eq!(rest_below("/r/a", "/r/"), "a");
        assert_eq!(rest_below("/r", "/r"), "");
        assert_eq!(rest_below("/a", "/"), "a");
        assert_eq!(rest_below("//x/y", "/r"), "x/y");
    }

    #[test]
    fn the_answers_the_comments_warn_about() {
        assert!(!is_root(&normalize("//")) && is_root(&normalize("/.")) && is_root(&normalize("/a/..")));
        assert_eq!(join_relative("/r", "../x"), "/r/../x");
        assert_eq!(child_of("", "x"), "/x");
        assert!(!leads_above("/etc") && !leads_above("a/../.."));
        assert!(is_within("../x", "") && !is_within("/r-evil/x", "/r"));
        assert_eq!(rest_below("/r-evil/x", "/r"), "-evil/x");
        assert_eq!(rest_below("/other/x", "/r"), "other/x");
    }
}
