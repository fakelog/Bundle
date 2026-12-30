//! Host-side personal service deployment metadata. No service execution or
//! system-administrator authority is available through this component.
mod directory;
mod personal;
pub use personal::{Operation, PersonalStore, Plan, Selection, StartPlan};
