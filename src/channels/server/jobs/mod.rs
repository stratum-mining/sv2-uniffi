pub mod error;
pub mod extended;
pub mod standard;

use crate::messages::{
    inner_to_sv2_message, mining::SetCustomMiningJob, template_distribution::NewTemplate,
    Sv2Message,
};
use channels_sv2::server::jobs::JobOrigin;
use parsers_sv2::{AnyMessageOwned, MiningOwned, TemplateDistributionOwned};

/// The message a server job was built from.
#[derive(uniffi::Enum)]
pub enum Sv2JobOrigin {
    NewTemplate {
        new_template: NewTemplate,
    },
    SetCustomMiningJob {
        set_custom_mining_job: SetCustomMiningJob,
    },
    /// A prebuilt job, whose bytes the job's message carries as given.
    Prebuilt,
}

impl Sv2JobOrigin {
    /// `None` if the message conversion does not give back the message it was given.
    pub(crate) fn from_inner(origin: &JobOrigin) -> Option<Self> {
        match origin {
            JobOrigin::NewTemplate(template) => {
                match inner_to_sv2_message(&AnyMessageOwned::TemplateDistribution(
                    TemplateDistributionOwned::NewTemplate(template.clone()),
                )) {
                    Sv2Message::NewTemplate { message } => Some(Self::NewTemplate {
                        new_template: message,
                    }),
                    _ => None,
                }
            }
            JobOrigin::SetCustomMiningJob(job) => {
                match inner_to_sv2_message(&AnyMessageOwned::Mining(
                    MiningOwned::SetCustomMiningJob(job.clone()),
                )) {
                    Sv2Message::SetCustomMiningJob { message } => Some(Self::SetCustomMiningJob {
                        set_custom_mining_job: message,
                    }),
                    _ => None,
                }
            }
            JobOrigin::Prebuilt => Some(Self::Prebuilt),
        }
    }
}
