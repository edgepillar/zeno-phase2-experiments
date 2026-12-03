use alloc::vec::Vec;

use crate::{
    Path, ReplayError,
    wire::{MAX_STATE_VALUE, asset, cut, finish, read_u16, read_u32, read_u64, sized, take},
};

pub(crate) const MAX_CONTRACT_MESSAGES: usize = 32;
pub(crate) const MAX_RESULT_MESSAGES: usize = MAX_CONTRACT_MESSAGES + 1;
const MAX_EVENTS: usize = 64;
const MAX_EVENT_TOPICS: usize = 4;
const MAX_EVENT_DATA: usize = 1 << 10;
const MAX_MESSAGE_PAYLOAD: usize = 8 << 10;
const DELETE: u32 = u32::MAX;

pub(crate) struct LocalChange<'a> {
    pub(crate) key: &'a [u8],
    pub(crate) value: Option<&'a [u8]>,
}

pub(crate) struct Event<'a> {
    pub(crate) source: Path,
    pub(crate) encoded: &'a [u8],
    pub(crate) data_len: usize,
}

pub(crate) struct Message<'a> {
    pub(crate) source: Path,
    pub(crate) encoded: &'a [u8],
    pub(crate) payload_len: usize,
    pub(crate) withdrawal: Option<(Path, Path)>,
}

pub(crate) struct ContractEffects<'a> {
    pub(crate) index: u64,
    pub(crate) diff: Vec<LocalChange<'a>>,
    pub(crate) events: Vec<Event<'a>>,
    pub(crate) messages: Vec<Message<'a>>,
    pub(crate) return_data: &'a [u8],
    pub(crate) claimed: Path,
}

pub(crate) fn decode(raw: &[u8]) -> Result<ContractEffects<'_>, ReplayError> {
    let effects = parse(raw, false)?;
    // The rootless and rooted codecs share a version. Reject ambiguous blobs.
    if parse(raw, true).is_ok() {
        return Err(ReplayError::Witness);
    }
    Ok(effects)
}

pub(crate) fn decode_result(raw: &[u8]) -> Result<ContractEffects<'_>, ReplayError> {
    parse(raw, true)
}

fn parse(mut raw: &[u8], rooted: bool) -> Result<ContractEffects<'_>, ReplayError> {
    if read_u16(&mut raw)? != 1 {
        return Err(ReplayError::Witness);
    }
    let index = read_u64(&mut raw)?;
    if rooted {
        cut(&mut raw, 64)?;
    }
    let changes = count(&mut raw, if rooted { 36 } else { 8 }, usize::MAX)?;
    let mut diff: Vec<LocalChange<'_>> = Vec::with_capacity(changes);
    for _ in 0..changes {
        let key = if rooted {
            let key = cut(&mut raw, 32)?;
            if diff.last().is_some_and(|entry| entry.key >= key) {
                return Err(ReplayError::Witness);
            }
            key
        } else {
            sized(&mut raw, 32)?
        };
        let length = read_u32(&mut raw)?;
        let value = match length {
            DELETE => None,
            length if length as usize <= MAX_STATE_VALUE => Some(cut(&mut raw, length as usize)?),
            _ => return Err(ReplayError::Witness),
        };
        diff.push(LocalChange { key, value });
    }
    let event_count = count(&mut raw, 52, MAX_EVENTS)?;
    let mut events = Vec::with_capacity(event_count);
    for ordinal in 0..event_count {
        let start = raw;
        let source = take(&mut raw)?;
        check_index(&mut raw, index, ordinal)?;
        let topics = count(&mut raw, 32, MAX_EVENT_TOPICS)?;
        cut(&mut raw, 32 * topics)?;
        let data_len = sized(&mut raw, MAX_EVENT_DATA)?.len();
        events.push(Event {
            source,
            encoded: &start[..start.len() - raw.len()],
            data_len,
        });
    }
    let limit = if rooted {
        MAX_RESULT_MESSAGES
    } else {
        MAX_CONTRACT_MESSAGES
    };
    let message_count = count(&mut raw, 81, limit)?;
    let mut messages = Vec::with_capacity(message_count);
    for ordinal in 0..message_count {
        let start = raw;
        let source = take(&mut raw)?;
        check_index(&mut raw, index, ordinal)?;
        let [kind] = take(&mut raw)?;
        let withdrawal = match kind {
            0 => {
                cut(&mut raw, 32)?;
                None
            }
            1 => {
                cut(&mut raw, 20)?;
                Some((asset(&mut raw)?, take(&mut raw)?))
            }
            _ => return Err(ReplayError::Witness),
        };
        let payload_len = sized(&mut raw, MAX_MESSAGE_PAYLOAD)?.len();
        if withdrawal.is_some() && payload_len != 0 {
            return Err(ReplayError::Witness);
        }
        messages.push(Message {
            source,
            encoded: &start[..start.len() - raw.len()],
            payload_len,
            withdrawal,
        });
    }
    let return_data = sized(&mut raw, u32::MAX as usize)?;
    let claimed = take(&mut raw)?;
    finish(raw)?;
    Ok(ContractEffects {
        index,
        diff,
        events,
        messages,
        return_data,
        claimed,
    })
}

fn count(raw: &mut &[u8], min_entry: usize, max: usize) -> Result<usize, ReplayError> {
    let count = read_u32(raw)? as usize;
    if count > max || count > raw.len() / min_entry {
        return Err(ReplayError::Witness);
    }
    Ok(count)
}

fn check_index(raw: &mut &[u8], input_index: u64, ordinal: usize) -> Result<(), ReplayError> {
    if read_u64(raw)? != input_index || read_u32(raw)? as usize != ordinal {
        return Err(ReplayError::Witness);
    }
    Ok(())
}
