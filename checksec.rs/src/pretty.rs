use serde_json::Value;
#[cfg(feature = "color")]
use yansi::Paint;

pub(crate) fn print(value: &Value) {
    let json = format!("{value:#}");
    #[cfg(feature = "color")]
    if yansi::is_enabled() {
        println!("{}", highlight(&json));
        return;
    }
    println!("{json}");
}

// Color only complete tokens in serde_json's pretty output. Leave its spacing,
// escaping, numbers, booleans and nulls unchanged.
#[cfg(feature = "color")]
fn highlight(json: &str) -> String {
    let mut output = String::with_capacity(json.len());
    let mut chars = json.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        match ch {
            '{' | '}' | '[' | ']' => output.push_str(&ch.bold().to_string()),
            '"' => {
                while let Some((end, ch)) = chars.next() {
                    if ch == '\\' {
                        chars.next();
                    } else if ch == '"' {
                        let token = &json[start..=end];
                        let painted = if let Some((_, ':')) = chars.peek() {
                            token.bold().blue()
                        } else {
                            token.green()
                        };
                        output.push_str(&painted.to_string());
                        break;
                    }
                }
            }
            _ => output.push(ch),
        }
    }
    output
}

#[cfg(all(test, feature = "color"))]
mod tests {
    use super::highlight;

    #[test]
    fn highlight_preserves_escaped_strings_and_nested_values() {
        let value = serde_json::json!({
            "é\":": ["a\":b", "\\", "{}[]", true, null, 42, [], {}]
        });
        let plain = format!("{value:#}");
        let colored = highlight(&plain);
        let mut text = colored.as_str();
        let mut stripped = String::new();
        while let Some((prefix, escape)) = text.split_once("\x1b[") {
            stripped.push_str(prefix);
            text = escape.split_once('m').expect("terminated style").1;
        }
        stripped.push_str(text);
        assert_eq!(stripped, plain);
        if yansi::is_enabled() {
            assert!(colored.contains("\x1b[32m\"{}[]\"\x1b[0m"));
            assert!(colored.contains("\x1b[1;34m"));
        }
    }
}
