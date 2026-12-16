// Copyright (C) 2026 Shirofune Security Co., Ltd.
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, AND NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! Bash history entries, optionally delimited by a `#<epoch seconds>` line.

use super::{LineParser, ParseContext};
use crate::event::ParsedEvent;
use crate::logsource::LogSourceTag;
use chrono::{DateTime, Utc};

struct HistoryEntry {
    timestamp: Option<DateTime<Utc>>,
    command: String,
}

pub(super) struct BashHistoryParser {
    ctx: ParseContext,
    /// Once a marker is seen, the next marker delimits this command, including any continuations.
    entry: Option<HistoryEntry>,
}

impl BashHistoryParser {
    pub(super) fn new(ctx: ParseContext) -> Self {
        Self { ctx, entry: None }
    }

    fn event(&self, command: &str, timestamp: Option<DateTime<Utc>>) -> ParsedEvent {
        let mut event = ParsedEvent::new(command, &LogSourceTag::LINUX_BASH_HISTORY);
        event.timestamp = timestamp.map(|time| time.fixed_offset());
        event.tz_explicit = timestamp.is_some();
        event.push("CommandLine", command);
        self.ctx.finish(&mut event);
        event
    }
}

impl LineParser for BashHistoryParser {
    fn parse_line(&mut self, line: &str) -> Option<ParsedEvent> {
        if let Some(marker) = line.strip_prefix('#')
            && marker.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            let previous = self.finish();
            // A malformed or out-of-range marker still divides records, but supplies no time.
            let timestamp = marker
                .parse::<i64>()
                .ok()
                .and_then(|seconds| DateTime::from_timestamp(seconds, 0));
            self.entry = Some(HistoryEntry {
                timestamp,
                command: String::new(),
            });
            return previous;
        }

        let Some(entry) = &mut self.entry else {
            return (!line.trim().is_empty()).then(|| self.event(line, None));
        };
        if !entry.command.is_empty() {
            entry.command.push('\n');
            entry.command.push_str(line);
        } else if !line.trim().is_empty() {
            entry.command.push_str(line);
        }
        None
    }

    fn is_pending(&self) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|entry| !entry.command.is_empty())
    }

    fn finish(&mut self) -> Option<ParsedEvent> {
        let entry = self.entry.take()?;
        (!entry.command.is_empty()).then(|| self.event(&entry.command, entry.timestamp))
    }
}
