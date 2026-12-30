//! The state of a program and the execution of instructions.
//!
//! A [`Machine`] holds registers, temporaries, and memory, with values of
//! one [`Domain`], and runs the p-code of one instruction at a time. What
//! differs between finding a witness and replaying it, such as how to pick
//! the side of a branch, the value of an unknown input, or the address of
//! a symbolic pointer, comes from a [`Driver`].

use std::collections::BTreeMap;

use capibara_ir::{Instruction, LanguageInfo, Opcode, SpaceKind, Varnode};
use capibara_loader::Image;

use crate::value::Domain;

/// Supplies the choices that the interpreter can't make on its own.
pub trait Driver<D: Domain> {
    /// Returns the value of a register on entry, by the name of the
    /// largest register that holds it.
    fn initial_register(&mut self, domain: &mut D, name: &str, size: u32) -> D::Value;

    /// Returns the byte at an address that neither the image nor an
    /// earlier store gave a value. `epoch` counts the calls that execution
    /// skipped before the read, since each may have changed memory.
    fn free_memory(&mut self, domain: &mut D, address: u64, epoch: u32) -> D::Value;

    /// Returns a value that the interpreter doesn't compute, such as the
    /// result of an operation without semantics, at the instruction at
    /// `address`. `None` stops execution.
    fn unknown(&mut self, domain: &mut D, address: u64, size: u32) -> Option<D::Value>;

    /// Decides a conditional branch inside an instruction. `None` stops
    /// execution.
    fn decide(&mut self, domain: &mut D, condition: &D::Value) -> Option<bool>;

    /// Makes an address concrete. `None` stops execution.
    fn address(&mut self, domain: &mut D, address: &D::Value) -> Option<u64>;

    /// Returns true if the driver computes some operations that the
    /// language declares without semantics, with [`Driver::user_op`].
    fn computes_user_ops(&self) -> bool {
        false
    }

    /// Computes an operation that the language declares without semantics,
    /// by name, from its inputs. None makes the result a value from
    /// [`Driver::unknown`].
    fn user_op(
        &mut self,
        _domain: &mut D,
        _name: &str,
        _inputs: &[D::Value],
        _size: u32,
    ) -> Option<D::Value> {
        None
    }
}

/// How control leaves an instruction.
#[derive(Clone, Debug)]
pub enum Exit<V> {
    /// To the next instruction.
    Next,
    /// To an address.
    Jump(u64),
    /// To `target` if `condition` holds, and to the next instruction if not.
    Conditional {
        /// The condition, a one-byte boolean.
        condition: V,
        /// The target when the condition holds.
        target: u64,
    },
    /// To a computed address.
    Indirect(V),
    /// A call to an address. The call instruction has pushed the return
    /// address.
    Call(u64),
    /// A call to a computed address.
    CallIndirect(V),
    /// A return to a computed address.
    Return(V),
}

/// Why execution stopped before the end of an instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The driver gave up.
    Abandoned,
    /// A value is too wide for the domain.
    TooWide,
    /// The p-code is malformed, for example a branch out of the operations
    /// of the instruction.
    Malformed,
}

/// Registers, temporaries, and memory.
#[derive(Clone, Debug)]
pub struct Machine<'a, D: Domain> {
    language: &'a LanguageInfo,
    image: &'a Image,
    /// Register cells by offset: storage that overlapping registers share,
    /// with its size and the name of its largest register.
    cells: BTreeMap<u64, (u32, String)>,
    /// The values of register cells, by offset. Ordered maps, here and for
    /// memory, free solver terms in the same order in every run: Z3 reuses
    /// the identifiers of freed terms, and the identifiers of new terms
    /// steer its search, so a different order could change what a check
    /// with a resource limit answers.
    registers: BTreeMap<u64, D::Value>,
    /// The temporaries of the current instruction, by offset and size,
    /// oldest first.
    temporaries: Vec<((u64, u32), D::Value)>,
    /// Bytes that stores wrote.
    memory: BTreeMap<u64, D::Value>,
    /// The register that system calls return values in.
    system_call_result: Option<Varnode>,
    /// The writable sections of the image, as start and end addresses.
    writable: Vec<(u64, u64)>,
    /// The number of calls that execution skipped, after which writable
    /// memory may hold anything.
    epoch: u32,
    /// The stores since the last call to [`Machine::take_stores`], as
    /// addresses and sizes, if the machine records them.
    stores: Option<Vec<(u64, u32)>>,
}

impl<'a, D: Domain> Machine<'a, D> {
    /// Creates a machine whose memory is the image.
    pub fn new(language: &'a LanguageInfo, image: &'a Image) -> Machine<'a, D> {
        let mut ranges: Vec<(u64, u64)> = language
            .registers
            .all()
            .iter()
            .filter(|register| register.varnode.size > 0)
            .map(|register| {
                let start = register.varnode.offset;
                (start, start + u64::from(register.varnode.size))
            })
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start < last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut cells = BTreeMap::new();
        for (start, end) in merged {
            let size = (end - start) as u32;
            let name = language
                .registers
                .at(&Varnode::new(
                    language.registers.all()[0].varnode.space,
                    start,
                    size,
                ))
                .map(|register| register.name.clone())
                .or_else(|| {
                    language
                        .registers
                        .all()
                        .iter()
                        .filter(|register| register.varnode.offset == start)
                        .max_by_key(|register| register.varnode.size)
                        .map(|register| register.name.clone())
                })
                .unwrap_or_else(|| format!("register_{start:x}"));
            cells.insert(start, (size, name));
        }
        Machine {
            language,
            image,
            cells,
            registers: BTreeMap::new(),
            temporaries: Vec::new(),
            memory: BTreeMap::new(),
            system_call_result: None,
            writable: image
                .sections
                .iter()
                .filter(|section| section.permissions.write && !section.permissions.execute)
                .map(|section| {
                    (
                        section.address,
                        section.address.saturating_add(section.size),
                    )
                })
                .collect(),
            epoch: 0,
            stores: None,
        }
    }

    /// Starts recording the address and size of every store to memory.
    pub fn record_stores(&mut self) {
        self.stores.get_or_insert_with(Vec::new);
    }

    /// Returns the stores recorded since the last call, in order.
    pub fn take_stores(&mut self) -> Vec<(u64, u32)> {
        self.stores.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Returns the value of memory that a store or the image gave, without
    /// asking the driver, one byte at a time.
    pub fn stored_byte(&self, address: u64) -> Option<&D::Value> {
        self.memory.get(&address)
    }

    /// Records that execution skipped a call, which may have changed any
    /// writable data of the image: the values that the image and earlier
    /// stores gave it are forgotten, and later reads give free values.
    /// Writes to the stack and other memory are kept.
    pub fn skip_call(&mut self) {
        self.epoch += 1;
        let writable = &self.writable;
        self.memory.retain(|address, _| {
            !writable
                .iter()
                .any(|&(start, end)| (start..end).contains(address))
        });
    }

    fn is_writable(&self, address: u64) -> bool {
        self.writable
            .iter()
            .any(|&(start, end)| (start..end).contains(&address))
    }

    /// Makes system calls, which Sleigh describes as operations without
    /// semantics, return a value that the driver supplies in `register`.
    pub fn set_system_call_result(&mut self, register: Varnode) {
        self.system_call_result = Some(register);
    }

    /// Returns true if an operation without semantics is a system call.
    fn is_system_call(&self, op: &capibara_ir::PcodeOp) -> bool {
        op.inputs
            .first()
            .and_then(|index| self.language.user_ops.get(index.offset as usize))
            .is_some_and(|name| {
                matches!(
                    name.as_str(),
                    "syscall" | "swi" | "sysenter" | "CallSupervisor"
                )
            })
    }

    /// Returns the cell that holds a register varnode: its offset, size,
    /// and name.
    fn cell(&self, varnode: &Varnode) -> Option<(u64, u32, &str)> {
        let (&start, (size, name)) = self.cells.range(..=varnode.offset).next_back()?;
        let end = start + u64::from(*size);
        (varnode.offset + u64::from(varnode.size) <= end).then_some((start, *size, name.as_str()))
    }

    fn is_register_space(&self, varnode: &Varnode) -> bool {
        self.language
            .space(varnode.space)
            .is_some_and(|space| space.kind == SpaceKind::Processor && space.name == "register")
    }

    /// Sets a register by name to a value of its size.
    pub fn set_register(&mut self, domain: &mut D, name: &str, value: D::Value) -> bool {
        let Some(register) = self.language.registers.by_name(name) else {
            return false;
        };
        let varnode = register.varnode;
        let Some((start, size, _)) = self.cell(&varnode) else {
            return false;
        };
        let _ = size;
        let mut driver = NoDriver;
        let old = self.cell_value(domain, &mut driver, start);
        let new = match old {
            Some(old) => self.insert(domain, &old, &value, (varnode.offset - start) as u32),
            None => value,
        };
        self.registers.insert(start, new);
        true
    }

    /// Returns the value of a register by name, if it has one yet.
    pub fn register(&mut self, domain: &mut D, name: &str) -> Option<D::Value> {
        let varnode = self.language.registers.by_name(name)?.varnode;
        let (start, _, _) = self.cell(&varnode)?;
        let whole = self.registers.get(&start)?.clone();
        Some(domain.extract(&whole, (varnode.offset - start) as u32, varnode.size))
    }

    fn cell_value(
        &mut self,
        domain: &mut D,
        driver: &mut dyn Driver<D>,
        start: u64,
    ) -> Option<D::Value> {
        if let Some(value) = self.registers.get(&start) {
            return Some(value.clone());
        }
        let (size, name) = self.cells.get(&start)?.clone();
        let value = driver.initial_register(domain, &name, size);
        self.registers.insert(start, value.clone());
        Some(value)
    }

    /// Returns `whole` with `part` written at byte `offset`.
    fn insert(&self, domain: &mut D, whole: &D::Value, part: &D::Value, offset: u32) -> D::Value {
        let whole_size = domain.size(whole);
        let part_size = domain.size(part);
        let end = offset + part_size;
        let mut value = part.clone();
        if offset > 0 {
            let low = domain.extract(whole, 0, offset);
            value = domain.concat(&value, &low);
        }
        if end < whole_size {
            let high = domain.extract(whole, end, whole_size - end);
            value = domain.concat(&high, &value);
        }
        value
    }

    /// Reads a varnode.
    pub fn read(
        &mut self,
        domain: &mut D,
        driver: &mut dyn Driver<D>,
        varnode: &Varnode,
    ) -> Result<D::Value, Stop> {
        if varnode.space == self.language.constant_space {
            return Ok(domain.constant(u128::from(varnode.offset), varnode.size));
        }
        if varnode.space == self.language.unique_space {
            // The latest temporary at the offset that is at least as wide.
            let wider = self
                .temporaries
                .iter()
                .rev()
                .find(|((offset, size), _)| *offset == varnode.offset && *size >= varnode.size)
                .map(|(_, value)| value.clone());
            return match wider {
                Some(value) => Ok(domain.extract(&value, 0, varnode.size)),
                None => Ok(domain.constant(0, varnode.size)),
            };
        }
        if self.is_register_space(varnode) {
            let Some((start, _, _)) = self.cell(varnode) else {
                return Err(Stop::Malformed);
            };
            let whole = self
                .cell_value(domain, driver, start)
                .ok_or(Stop::Malformed)?;
            return Ok(domain.extract(&whole, (varnode.offset - start) as u32, varnode.size));
        }
        self.load(domain, driver, varnode.offset, varnode.size)
    }

    /// Writes a varnode.
    pub fn write(
        &mut self,
        domain: &mut D,
        driver: &mut dyn Driver<D>,
        varnode: &Varnode,
        value: D::Value,
    ) -> Result<(), Stop> {
        if varnode.space == self.language.unique_space {
            let key = (varnode.offset, varnode.size);
            self.temporaries.retain(|(known, _)| *known != key);
            self.temporaries.push((key, value));
            return Ok(());
        }
        if self.is_register_space(varnode) {
            let Some((start, size, _)) = self.cell(varnode) else {
                return Err(Stop::Malformed);
            };
            let offset = (varnode.offset - start) as u32;
            let new = if offset == 0 && varnode.size == size {
                value
            } else {
                let whole = self
                    .cell_value(domain, driver, start)
                    .ok_or(Stop::Malformed)?;
                self.insert(domain, &whole, &value, offset)
            };
            self.registers.insert(start, new);
            return Ok(());
        }
        self.store(domain, varnode.offset, &value);
        Ok(())
    }

    /// Reads `size` bytes of memory, little-endian.
    pub fn load(
        &mut self,
        domain: &mut D,
        driver: &mut dyn Driver<D>,
        address: u64,
        size: u32,
    ) -> Result<D::Value, Stop> {
        let mut value: Option<D::Value> = None;
        for index in 0..u64::from(size) {
            let byte_address = address.wrapping_add(index);
            let image_byte = self
                .image
                .read_u8(byte_address)
                .filter(|_| self.epoch == 0 || !self.is_writable(byte_address));
            let byte = match (self.memory.get(&byte_address), image_byte) {
                (Some(byte), _) => byte.clone(),
                (None, Some(byte)) => domain.constant(u128::from(byte), 1),
                (None, None) => driver.free_memory(domain, byte_address, self.epoch),
            };
            value = Some(match value {
                None => byte,
                Some(low) => domain.concat(&byte, &low),
            });
        }
        value.ok_or(Stop::Malformed)
    }

    /// Writes a value to memory, little-endian.
    pub fn store(&mut self, domain: &mut D, address: u64, value: &D::Value) {
        if let Some(stores) = &mut self.stores {
            stores.push((address, domain.size(value)));
        }
        for index in 0..domain.size(value) {
            let byte = domain.extract(value, index, 1);
            self.memory
                .insert(address.wrapping_add(u64::from(index)), byte);
        }
    }

    /// Runs the p-code of an instruction and says where control goes.
    pub fn execute(
        &mut self,
        domain: &mut D,
        driver: &mut dyn Driver<D>,
        instruction: &Instruction,
    ) -> Result<Exit<D::Value>, Stop> {
        self.temporaries.clear();
        let ops = &instruction.ops;
        let mut index = 0usize;
        // REP prefixes loop within the operations, so bound them.
        let mut budget = 64 * ops.len().max(1) + 4096;
        while let Some(op) = ops.get(index) {
            budget = budget.checked_sub(1).ok_or(Stop::Abandoned)?;
            let relative = |varnode: &Varnode| -> Result<usize, Stop> {
                let size = varnode.size.clamp(1, 8);
                let shift = 64 - 8 * size;
                let delta = ((varnode.offset << shift) as i64) >> shift;
                let target = index as i64 + delta;
                if target < 0 || target as usize > ops.len() {
                    return Err(Stop::Malformed);
                }
                Ok(target as usize)
            };
            match op.opcode {
                Opcode::Branch => {
                    let target = op.inputs.first().ok_or(Stop::Malformed)?;
                    if target.space == self.language.constant_space {
                        index = relative(target)?;
                        continue;
                    }
                    return Ok(Exit::Jump(target.offset));
                }
                Opcode::CBranch => {
                    let [target, condition] = op.inputs.as_slice() else {
                        return Err(Stop::Malformed);
                    };
                    let condition = self.read(domain, driver, condition)?;
                    if target.space == self.language.constant_space {
                        let taken = driver.decide(domain, &condition).ok_or(Stop::Abandoned)?;
                        index = if taken { relative(target)? } else { index + 1 };
                        continue;
                    }
                    if index + 1 == ops.len() {
                        return Ok(Exit::Conditional {
                            condition,
                            target: target.offset,
                        });
                    }
                    if driver.decide(domain, &condition).ok_or(Stop::Abandoned)? {
                        return Ok(if target.offset == instruction.next_address() {
                            Exit::Next
                        } else {
                            Exit::Jump(target.offset)
                        });
                    }
                }
                Opcode::BranchInd => {
                    let target = op.inputs.first().ok_or(Stop::Malformed)?;
                    return Ok(Exit::Indirect(self.read(domain, driver, target)?));
                }
                Opcode::Call => {
                    let target = op.inputs.first().ok_or(Stop::Malformed)?;
                    return Ok(Exit::Call(target.offset));
                }
                Opcode::CallInd => {
                    let target = op.inputs.first().ok_or(Stop::Malformed)?;
                    return Ok(Exit::CallIndirect(self.read(domain, driver, target)?));
                }
                Opcode::Return => {
                    let target = op.inputs.first().ok_or(Stop::Malformed)?;
                    return Ok(Exit::Return(self.read(domain, driver, target)?));
                }
                Opcode::Load => {
                    let (Some(address), Some(output)) = (op.inputs.get(1), op.output) else {
                        return Err(Stop::Malformed);
                    };
                    let address = self.read(domain, driver, address)?;
                    let address = driver.address(domain, &address).ok_or(Stop::Abandoned)?;
                    let value = self.load(domain, driver, address, output.size)?;
                    self.write(domain, driver, &output, value)?;
                }
                Opcode::Store => {
                    let (Some(address), Some(value)) = (op.inputs.get(1), op.inputs.get(2)) else {
                        return Err(Stop::Malformed);
                    };
                    let address = self.read(domain, driver, address)?;
                    let value = self.read(domain, driver, value)?;
                    let address = driver.address(domain, &address).ok_or(Stop::Abandoned)?;
                    self.store(domain, address, &value);
                }
                Opcode::CallOther if op.output.is_none() && self.is_system_call(op) => {
                    if let Some(register) = self.system_call_result {
                        let value = driver
                            .unknown(domain, instruction.address, register.size)
                            .ok_or(Stop::Abandoned)?;
                        self.write(domain, driver, &register, value)?;
                    }
                }
                _ => {
                    if let Some(output) = op.output {
                        let mut inputs = Vec::with_capacity(op.inputs.len());
                        let user_op = (op.opcode == Opcode::CallOther)
                            .then(|| op.inputs.first())
                            .flatten()
                            .and_then(|index| self.language.user_ops.get(index.offset as usize));
                        if op.opcode != Opcode::CallOther {
                            for input in &op.inputs {
                                inputs.push(self.read(domain, driver, input)?);
                            }
                        } else if user_op.is_some() && driver.computes_user_ops() {
                            for input in &op.inputs[1..] {
                                inputs.push(self.read(domain, driver, input)?);
                            }
                        }
                        let computed = match user_op {
                            Some(name) if driver.computes_user_ops() => {
                                driver.user_op(domain, name, &inputs, output.size)
                            }
                            Some(_) => None,
                            None => domain.operate(op.opcode, &inputs, output.size),
                        };
                        let value = match computed {
                            Some(value) => value,
                            None => driver
                                .unknown(domain, instruction.address, output.size)
                                .ok_or(Stop::Abandoned)?,
                        };
                        if domain.size(&value) != output.size {
                            return Err(Stop::TooWide);
                        }
                        self.write(domain, driver, &output, value)?;
                    }
                }
            }
            index += 1;
        }
        Ok(Exit::Next)
    }
}

/// A driver for setting registers, which never needs to choose.
struct NoDriver;

impl<D: Domain> Driver<D> for NoDriver {
    fn initial_register(&mut self, domain: &mut D, _: &str, size: u32) -> D::Value {
        domain.constant(0, size)
    }

    fn free_memory(&mut self, domain: &mut D, _: u64, _: u32) -> D::Value {
        domain.constant(0, 1)
    }

    fn unknown(&mut self, _: &mut D, _: u64, _: u32) -> Option<D::Value> {
        None
    }

    fn decide(&mut self, _: &mut D, _: &D::Value) -> Option<bool> {
        None
    }

    fn address(&mut self, _: &mut D, _: &D::Value) -> Option<u64> {
        None
    }
}
