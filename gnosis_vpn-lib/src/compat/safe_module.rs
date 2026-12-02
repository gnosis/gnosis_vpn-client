use edgli::SafeModuleDeploymentResult;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SafeModule {
    pub safe_address: String,
    pub module_address: String,
}

impl SafeModule {
    /// Addresses are hex strings, so a hand-edited cache may differ only in case.
    pub fn matches(&self, other: &SafeModule) -> bool {
        let same_safe = self.safe_address.eq_ignore_ascii_case(&other.safe_address);
        let same_module = self.module_address.eq_ignore_ascii_case(&other.module_address);
        same_safe && same_module
    }
}

impl From<SafeModuleDeploymentResult> for SafeModule {
    fn from(result: SafeModuleDeploymentResult) -> Self {
        SafeModule {
            safe_address: result.safe_address.to_string(),
            module_address: result.module_address.to_string(),
        }
    }
}
