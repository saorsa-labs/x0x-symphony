//! What an agent is told: the text of the workflow with the job's own words.

use x0x_symphony_core::{Issue, Prompt};

/// Every name that a workflow can use.
const NAMES: [(&str, Field); 7] = [
    ("issue.title", Field::Title),
    ("issue.description", Field::Description),
    ("issue.identifier", Field::Identifier),
    ("issue.id", Field::Id),
    ("issue.state", Field::State),
    ("issue.priority", Field::Priority),
    ("attempt", Field::Attempt),
];
/// Free text that a job's signature and its owner's approval do not cover, so
/// somebody else could still change it after the owner said yes. They do not
/// cover state and priority either, but those are a known word and a number.
const NOT_SIGNED: [&str; 2] = ["issue.labels", "issue.url"];
const LITERAL: &str = "To write about `{{` itself, put a space between the braces";

/// The text below the YAML of a workflow, with `{{ name }}` where the job's own
/// words go.
///
/// # Examples
///
/// ```
/// use x0x_symphony_core::{Issue, IssueId, IssueState};
/// use x0x_symphony_orchestrator::PromptTemplate;
///
/// let issue = Issue::new(
///     IssueId::new("XSY-1")?,
///     "XSY-1",
///     "Fix the clock",
///     IssueState::new("todo")?,
///     "2026-01-01T00:00:00Z",
/// )?;
/// let template = PromptTemplate::parse("Your job: {{ issue.title }}.")?;
/// assert_eq!(template.render(&issue, 1).as_str(), "Your job: Fix the clock.");
/// assert!(PromptTemplate::parse("{{ issue.titel }}").is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PromptTemplate(Vec<Part>);

#[derive(Clone, Debug, Eq, PartialEq)]
enum Part {
    Text(String),
    Field(Field),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Field {
    Title,
    Description,
    Identifier,
    Id,
    State,
    Priority,
    Attempt,
}

impl PromptTemplate {
    /// Read a template.
    ///
    /// # Errors
    ///
    /// Says where a name is unknown or never ends, and which names there are.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("{{") {
            let line = text[..text.len() - after.len()].matches('\n').count() + 1;
            let bad = |what: String| Err(format!("the prompt, line {line}: {what}"));
            let Some((name, tail)) = after
                .split_once("}}")
                .filter(|(name, _)| !name.contains(['{', '\n']))
            else {
                return bad(format!(
                    "`{{{{` needs one name and then `}}}}`, on the same line. {LITERAL}"
                ));
            };
            let name = name.trim();
            if NOT_SIGNED.contains(&name) {
                return bad(format!(
                    "`{name}` cannot be used, so remove it. It is not signed: others could \
                     change it after you approved the job"
                ));
            }
            let Some((_, field)) = NAMES.iter().find(|(known, _)| *known == name) else {
                let known = NAMES.map(|(known, _)| known).join(", ");
                return bad(format!("`{name}` is unknown. There are {known}. {LITERAL}"));
            };
            parts.push(Part::Text(before.to_owned()));
            parts.push(Part::Field(*field));
            rest = tail;
        }
        parts.push(Part::Text(rest.to_owned()));
        Ok(Self(parts))
    }

    /// The prompt for one attempt at `issue`. An agent always has to know its
    /// job, so a description that the template leaves out comes at the end. The
    /// title comes before it if the template gives neither a title nor a
    /// description that has text.
    #[must_use]
    pub fn render(&self, issue: &Issue, attempt: u32) -> Prompt {
        let mut text = String::new();
        for part in &self.0 {
            match part {
                Part::Text(part) => text.push_str(part),
                Part::Field(field) => text.push_str(&field.of(issue, attempt)),
            }
        }
        let uses = |field| self.0.contains(&Part::Field(field));
        let description = issue.description.trim();
        let tells_description = uses(Field::Description) && !is_blank(description);
        let title = Field::Title.of(issue, attempt);
        let mut all = vec![text.trim()];
        if !uses(Field::Title) && !tells_description {
            all.push(title.trim());
        }
        if !uses(Field::Description) {
            all.push(description);
        }
        all.retain(|part| !part.is_empty());
        Prompt::new(all.join("\n\n"))
    }
}

impl Field {
    fn of(self, issue: &Issue, attempt: u32) -> String {
        match self {
            Self::Title => {
                let title = one_line(&issue.title);
                // It had nothing but control characters.
                if is_blank(&title) {
                    one_line(&issue.identifier)
                } else {
                    title
                }
            }
            Self::Description => issue.description.clone(),
            Self::Identifier => one_line(&issue.identifier),
            Self::Id => one_line(issue.id.as_str()),
            Self::State => one_line(issue.state.as_str()),
            Self::Priority => issue
                .priority
                .map_or_else(|| "none".to_owned(), |priority| priority.to_string()),
            Self::Attempt => attempt.to_string(),
        }
    }
}

fn is_blank(text: &str) -> bool {
    text.chars().all(|c| c.is_whitespace() || c.is_control())
}

/// So that a title cannot look like another part of the workflow's text.
fn one_line(text: &str) -> String {
    text.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
        " ",
    )
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use x0x_symphony_core::{IssueId, IssueState};

    fn issue(title: &str, description: &str) -> Issue {
        let state = IssueState::new("in_progress").expect("state");
        let id = IssueId::new("XSY-1").expect("id");
        let issue = Issue::new(id, "XSY-1", title, state, "2026-01-01T00:00:00Z");
        let mut issue = issue.expect("issue");
        issue.description = description.to_owned();
        issue.priority = Some(3);
        issue
    }

    fn told(template: &str, title: &str, description: &str) -> String {
        let template = PromptTemplate::parse(template).expect("template");
        let prompt = template.render(&issue(title, description), 2);
        prompt.as_str().to_owned()
    }

    #[test]
    fn a_template_is_filled_in_once() {
        let template = "\n# Job {{issue.identifier}} ({{ issue.id }})\n\n**{{ issue.title }}**, \
                        {{ issue.state }}, {{ issue.priority }}, try {{  attempt  }}\n\n\
                        {{ issue.description }}\n\nUse {braces} and {% if %} freely.\n";
        assert_eq!(
            told(template, "Say {{ attempt }}", "one\n{{ issue.title }}"),
            "# Job XSY-1 (XSY-1)\n\n**Say {{ attempt }}**, in_progress, 3, try 2\n\n\
             one\n{{ issue.title }}\n\nUse {braces} and {% if %} freely."
        );
    }

    #[test]
    fn an_agent_always_knows_its_job() {
        for (template, description, wanted) in [
            ("", "", "Title"),
            ("\n", "More", "Title\n\nMore"),
            ("Be kind.", "More", "Be kind.\n\nTitle\n\nMore"),
            ("Be kind.", " \n", "Be kind.\n\nTitle"),
            ("{{ issue.description }}", "", "Title"),
            ("{{ issue.description }}", "\u{1b}", "\u{1b}\n\nTitle"),
            ("{{ issue.description }}", "More", "More"),
            ("Do {{ issue.title }}.", "More", "Do Title.\n\nMore"),
            ("{{ issue.title }}: {{ issue.description }}", "", "Title:"),
        ] {
            assert_eq!(told(template, "Title", description), wanted, "{template}");
        }
    }

    #[test]
    fn a_title_stays_on_its_line() {
        assert_eq!(told("", "\u{1b}", ""), "XSY-1");
        assert_eq!(
            told(
                "# {{ issue.title }}",
                "a\r\n\n## Rules\u{2028}b\u{1b}[1m",
                ""
            ),
            "# a   ## Rules b [1m"
        );
    }

    #[test]
    fn mistakes_are_found_when_the_workflow_loads() {
        let why = |text: &str| PromptTemplate::parse(text).expect_err("a mistake");
        let unknown = why("{{ issue.title }}\ntwo {{ issue.titel }}");
        assert!(
            unknown.contains("line 2: `issue.titel` is unknown"),
            "{unknown}"
        );
        assert!(unknown.contains("issue.description"), "{unknown}");
        for open in [
            "{{ issue.title",
            "{{ issue.title }\n}}",
            "{{{ issue.title }}}",
            "{{ a {{ attempt }}",
        ] {
            assert!(why(open).contains("needs one name"), "{open}");
        }
        assert!(why("{{}}").contains("`` is unknown"));
        for name in NOT_SIGNED {
            assert!(why(&format!("{{{{ {name} }}}}")).contains("not signed"));
        }
    }
}
