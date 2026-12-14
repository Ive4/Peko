//! Desktop implementation is provided by Engine; transition policy is shared.
pub use peko_client_core::runtime::proxy::{
    Backend, ProxyMode, ProxySelection, current, current_selection, restore_selection,
    select_selection,
};
